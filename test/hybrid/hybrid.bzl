"""Small actions for the hybrid (local + upstream) execution scenarios in tools/e2e.sh.

Each action runs the e2e action tool under a mnemonic chosen per target, so the
primary's `--routing-policy` can address it. `--define=hybrid_salt=<text>`
changes every action digest, so a scenario can rerun the same targets without
hitting results an earlier scenario left in an ActionCache. A target with
`salt_var` takes its salt from that define instead, and one with `pad_bytes`
pads its output with that much data derived from its label and salt, so the
CAS eviction scenarios can fill a small cache.
"""

def _hybrid_action_impl(ctx):
    out_file = ctx.actions.declare_file(ctx.label.name + ".txt")
    salt = ctx.var.get(ctx.attr.salt_var, "")
    args = ctx.actions.args()
    args.add("--out-file", out_file.path)
    if ctx.attr.sleep_ms:
        args.add("--sleep-ms", str(ctx.attr.sleep_ms))
    if ctx.attr.pad_bytes:
        args.add("--pad-bytes", str(ctx.attr.pad_bytes))
        args.add("--pad-seed", "%s:%s" % (ctx.label.name, salt))
    for src in ctx.files.srcs:
        args.add("--scan", src.path)
    ctx.actions.run(
        executable = ctx.executable.tool,
        inputs = ctx.files.srcs,
        outputs = [out_file],
        arguments = [args],
        env = {
            "ACTIOND_STRESS_CASE": ctx.label.name,
            "HYBRID_SALT": salt,
        },
        mnemonic = ctx.attr.mnemonic,
        progress_message = "Hybrid %{label}",
    )
    return DefaultInfo(files = depset([out_file]))

hybrid_action = rule(
    implementation = _hybrid_action_impl,
    attrs = {
        "mnemonic": attr.string(default = "HybridAction"),
        "pad_bytes": attr.int(default = 0),
        "salt_var": attr.string(default = "hybrid_salt"),
        "sleep_ms": attr.int(default = 0),
        "srcs": attr.label_list(allow_files = True),
        "tool": attr.label(
            default = "//tool:action-tool",
            allow_single_file = True,
            executable = True,
            cfg = "exec",
        ),
    },
)
