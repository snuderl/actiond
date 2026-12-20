#!/usr/bin/env python3
"""Verify actiond's sandbox behavior over the REAPI wire.

- Working directories that escape the action chroot are rejected as sandbox
  setup failures (INTERNAL).
- A program that cannot be exec'd is reported as FAILED_PRECONDITION with an
  ACTION_EXECUTABLE_UNAVAILABLE ErrorInfo naming the path and errno.
- The bash runtime's find and xargs are GNU-compatible (-delete, -print0/-0).
"""

import hashlib
import pathlib
import struct
import subprocess
import sys


CAS_METHOD = "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
EXECUTE_METHOD = "/build.bazel.remote.execution.v2.Execution/Execute"
EXECUTE_RESPONSE_TYPE = b"type.googleapis.com/build.bazel.remote.execution.v2.ExecuteResponse"
ERROR_INFO_TYPE = b"type.googleapis.com/google.rpc.ErrorInfo"
FAILED_PRECONDITION = 9
INTERNAL = 13


def varint(value):
    encoded = bytearray()
    while value >= 0x80:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def number_field(number, value):
    return varint(number << 3) + varint(value)


def bytes_field(number, value):
    if isinstance(value, str):
        value = value.encode()
    return varint((number << 3) | 2) + varint(len(value)) + value


def read_varint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise ValueError("truncated protobuf varint")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
    raise ValueError("invalid protobuf varint")


def fields(message):
    decoded = {}
    offset = 0
    while offset < len(message):
        tag, offset = read_varint(message, offset)
        number, wire = tag >> 3, tag & 7
        if number == 0:
            raise ValueError("invalid protobuf field number")
        if wire == 0:
            value, offset = read_varint(message, offset)
        elif wire == 2:
            size, offset = read_varint(message, offset)
            if size > len(message) - offset:
                raise ValueError("truncated protobuf field")
            value = message[offset : offset + size]
            offset += size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if size > len(message) - offset:
                raise ValueError("truncated fixed-width protobuf field")
            value = message[offset : offset + size]
            offset += size
        else:
            raise ValueError("unsupported protobuf wire type")
        decoded.setdefault(number, []).append(value)
    return decoded


def digest(data):
    return bytes_field(1, hashlib.sha256(data).hexdigest()) + number_field(2, len(data))


def grpc(endpoint, method, payload):
    request = b"\0" + struct.pack(">I", len(payload)) + payload
    command = [
        "curl",
        "--http2-prior-knowledge",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "60",
        "--header",
        "content-type: application/grpc",
        "--header",
        "te: trailers",
        "--data-binary",
        "@-",
        "http://" + endpoint + method,
    ]
    try:
        response = subprocess.run(
            command,
            input=request,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=70,
        ).stdout
    except subprocess.CalledProcessError as error:
        detail = error.stderr.decode(errors="replace").strip()
        raise RuntimeError("gRPC " + method + " failed: " + detail) from error

    messages = []
    offset = 0
    while offset < len(response):
        if len(response) - offset < 5:
            raise ValueError("truncated gRPC response header")
        compressed = response[offset]
        size = struct.unpack_from(">I", response, offset + 1)[0]
        offset += 5
        if compressed or size > len(response) - offset:
            raise ValueError("invalid gRPC response record")
        messages.append(response[offset : offset + size])
        offset += size
    if not messages:
        raise ValueError("missing gRPC response")
    return messages


def upload(endpoint, blobs):
    request = b"".join(
        bytes_field(2, bytes_field(1, blob_digest) + bytes_field(2, data))
        for blob_digest, data in blobs
    )
    response = fields(grpc(endpoint, CAS_METHOD, request)[-1])
    items = response.get(1, [])
    if len(items) != len(blobs):
        raise RuntimeError("BatchUpdateBlobs returned an unexpected blob count")
    for item in items:
        status = fields(fields(item).get(2, [b""])[-1])
        if status.get(1, [0])[-1] != 0:
            raise RuntimeError("BatchUpdateBlobs rejected a regression blob")


def execute(endpoint, action_digest, skip_cache_lookup=True):
    request = (number_field(3, 1) if skip_cache_lookup else b"") + bytes_field(6, action_digest)
    operation = fields(grpc(endpoint, EXECUTE_METHOD, request)[-1])
    if operation.get(3, [0])[-1] != 1:
        raise RuntimeError("Execute returned an incomplete operation")
    if 4 in operation:
        raise RuntimeError("Execute returned an unexpected operation error")
    if 5 not in operation:
        raise RuntimeError("Execute returned no response")

    packed = fields(operation[5][-1])
    if packed.get(1, [b""])[-1] != EXECUTE_RESPONSE_TYPE:
        raise RuntimeError("Execute returned an unexpected response type")
    if 2 not in packed:
        raise RuntimeError("Execute returned no encoded response")

    response = fields(packed[2][-1])
    status = fields(response.get(3, [b""])[-1])
    return status.get(1, [0])[-1], response.get(1, [None])[-1], status


def error_info(status):
    """The first google.rpc.ErrorInfo in a decoded Status as (reason, domain, metadata)."""
    for detail in status.get(3, []):
        packed = fields(detail)
        if packed.get(1, [b""])[-1] != ERROR_INFO_TYPE:
            continue
        info = fields(packed.get(2, [b""])[-1])
        metadata = {}
        for entry in info.get(3, []):
            entry = fields(entry)
            metadata[entry.get(1, [b""])[-1].decode()] = entry.get(2, [b""])[-1].decode()
        return info.get(1, [b""])[-1].decode(), info.get(2, [b""])[-1].decode(), metadata
    return None


def command(working_directory, arguments, output_paths=(), platform=()):
    message = b"".join(bytes_field(1, argument) for argument in arguments)
    if platform:
        message += bytes_field(
            5,
            b"".join(bytes_field(1, bytes_field(1, name) + bytes_field(2, value)) for name, value in platform),
        )
    message += bytes_field(6, working_directory)
    message += b"".join(bytes_field(7, path) for path in output_paths)
    return message


def elf_with_interpreter(machine, interpreter):
    """A minimal ELF64 executable whose only program header is PT_INTERP."""
    interp = interpreter.encode() + b"\0"
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    program_header = struct.pack("<IIQQQQQQ", 3, 4, 64 + 56, 0, 0, len(interp), len(interp), 1)
    return header + program_header + interp


# Scenarios whose program cannot be exec'd: argv, expected errno, cause, path
# and interpreter in the ErrorInfo metadata.
EXEC_FAILURES = (
    ("missing-absolute", ("/usr/bin/gcc", "-c", "x.c"), (), "ENOENT", "executable", "/usr/bin/gcc", None),
    ("missing-on-path", ("gcc", "--version"), (), "ENOENT", "executable", "gcc", None),
    ("not-executable", ("/workspace/plain",), (), "EACCES", "executable", "/workspace/plain", None),
    ("unknown-format", ("/workspace/garbage",), (), "ENOEXEC", "executable", "/workspace/garbage", None),
    (
        "missing-elf-interpreter",
        ("/workspace/dynamic",),
        (),
        "ENOENT",
        "elf_interpreter",
        "/workspace/dynamic",
        "/nonexistent/ld-actiond.so.1",
    ),
    (
        "missing-script-interpreter",
        ("/workspace/script",),
        (),
        "ENOENT",
        "script_interpreter",
        "/workspace/script",
        "/nonexistent/python3",
    ),
    # A persistent worker whose executable is missing: the worker spawn fails
    # the same way, and the cold-path fallback reports it.
    (
        "missing-worker-executable",
        ("/usr/bin/kotlinc-missing", "--flagfile=worker.params"),
        (("persistentWorkerKey", "ab" * 32),),
        "ENOENT",
        "executable",
        "/usr/bin/kotlinc-missing",
        None,
    ),
    # requires-bash=none mounts no shell even if the server defaults to bash.
    ("requires-bash-none", ("/bin/bash", "-c", "true"), (("requires-bash", "none"),), "ENOENT", "executable", "/bin/bash", None),
)

FINDUTILS_SCRIPT = r"""
set -euo pipefail
cd "$(mktemp -d)"
mkdir -p d/sub "d/with space"
: > d/a.x; : > d/sub/b.x; : > d/keep.y; : > "d/with space/c.y"
find d -name '*.x' -delete
test ! -e d/a.x
test ! -e d/sub/b.x
test -e d/keep.y
names="$(find d -type f -print0 | xargs -0 -n1 basename | sort | tr '\n' ,)"
test "${names}" = "c.y,keep.y,"
"""


def check_exec_failure(name, status, result, expected):
    errno, cause, path, interpreter = expected
    code = status.get(1, [0])[-1]
    if code != FAILED_PRECONDITION or result is not None:
        raise RuntimeError(f"{name}: expected FAILED_PRECONDITION without a result, got code {code}")
    message = status.get(2, [b""])[-1].decode()
    if not message.startswith(f"cannot execute {path}: {errno}"):
        raise RuntimeError(f"{name}: unexpected message {message!r}")
    info = error_info(status)
    if info is None:
        raise RuntimeError(f"{name}: no ErrorInfo detail")
    reason, domain, metadata = info
    if (reason, domain) != ("ACTION_EXECUTABLE_UNAVAILABLE", "actiond"):
        raise RuntimeError(f"{name}: unexpected ErrorInfo {reason}/{domain}")
    want = {"path": path, "errno": errno, "cause": cause}
    if interpreter is not None:
        want["interpreter"] = interpreter
    if metadata != want:
        raise RuntimeError(f"{name}: ErrorInfo metadata {metadata} != {want}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: e2e_sandbox_regression.py <host:port> <linux-action-tool>")
    endpoint = sys.argv[1]
    executable = pathlib.Path(sys.argv[2]).read_bytes()
    if executable[:4] != b"\x7fELF":
        raise SystemExit("the action tool is not an ELF binary")
    machine = struct.unpack_from("<H", executable, 18)[0]
    executable_digest = digest(executable)

    attacks = (
        ("proc-init-escape", "/proc/1/root/cas"),
        ("proc-self-escape", "/proc/self/cwd/cas"),
    )
    extra_files = (
        ("dynamic", elf_with_interpreter(machine, "/nonexistent/ld-actiond.so.1"), True),
        ("garbage", b"this is not a program\n", True),
        ("plain", b"#!/bin/sh\nexit 0\n", False),
        ("script", b"#!/nonexistent/python3\nprint(1)\n", True),
    )
    blobs = [(executable_digest, executable)]
    file_nodes = []
    for name, data, is_executable in extra_files:
        file_digest = digest(data)
        blobs.append((file_digest, data))
        file_nodes.append((name, file_digest, is_executable))
    file_nodes.append(("tool", executable_digest, True))
    directory = b"".join(
        bytes_field(1, bytes_field(1, name) + bytes_field(2, file_digest) + (number_field(4, 1) if is_executable else b""))
        for name, file_digest, is_executable in sorted(file_nodes)
    )
    for name, target in attacks:
        directory += bytes_field(3, bytes_field(1, name) + bytes_field(2, target))
    directory_digest = digest(directory)
    blobs.append((directory_digest, directory))

    scenarios = [
        (name, command(name, ("/workspace/tool",)), ("setup-failure",))
        for name, _ in attacks
    ]
    scenarios.append(
        (
            "staged-output-parent",
            command("sub", ("/workspace/tool", "--out-file", "out"), ("sub/out",)),
            ("output", "sub/out"),
        )
    )
    for name, arguments, platform, *expected in EXEC_FAILURES:
        scenarios.append((name, command("", arguments, platform=platform), ("exec-failure", *expected)))
    scenarios.append(
        (
            "gnu-findutils",
            command("", ("/bin/bash", "-c", FINDUTILS_SCRIPT), platform=(("requires-bash", ""),)),
            ("success",),
        )
    )

    actions = []
    for name, command_bytes, expectation in scenarios:
        command_digest = digest(command_bytes)
        action = bytes_field(1, command_digest) + bytes_field(2, directory_digest)
        # Exec-failure actions stay cacheable, so a cached failure would show up.
        if expectation[0] != "exec-failure":
            action += number_field(7, 1)
        action_digest = digest(action)
        blobs.extend(((command_digest, command_bytes), (action_digest, action)))
        actions.append((name, action_digest, expectation))
    upload(endpoint, blobs)

    for name, action_digest, expectation in actions:
        code, result, status = execute(endpoint, action_digest)
        kind = expectation[0]
        if kind == "setup-failure":
            if code != INTERNAL or result is not None:
                raise RuntimeError("working directory escaped its chroot: " + name)
            if error_info(status) is not None:
                raise RuntimeError("sandbox setup failure carried an exec-failure ErrorInfo: " + name)
            continue
        if kind == "exec-failure":
            check_exec_failure(name, status, result, expectation[1:])
            # Never cached: a second Execute must run (and fail) again, not hit the ActionCache.
            again_code, again_result, _ = execute(endpoint, action_digest, skip_cache_lookup=False)
            if again_code != FAILED_PRECONDITION or again_result is not None:
                raise RuntimeError(f"{name}: exec failure was served from the ActionCache")
            continue

        if code != 0 or result is None:
            raise RuntimeError(f"{name}: Execute failed with status {code}")
        action_result = fields(result)
        exit_code = action_result.get(4, [0])[-1]
        if exit_code != 0:
            raise RuntimeError(f"{name}: action exited with {exit_code} (see the actiond log for stderr)")
        if kind == "output":
            output_path = expectation[1]
            outputs = [fields(output) for output in action_result.get(2, [])]
            if not any(
                output.get(1, [b""])[-1] == output_path.encode()
                and 2 in output
                and fields(output[2][-1]).get(2, [0])[-1] > 0
                for output in outputs
            ):
                raise RuntimeError("benign staged working directory did not produce its declared output")

    print("sandbox regressions passed: chroot escapes, exec failures, GNU findutils")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as error:
        print("sandbox regression failed: " + str(error), file=sys.stderr)
        raise SystemExit(1)
