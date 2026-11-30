# AUD-013 harnesses

AUD-013 reviewed `b2be9ebb55292c381e4e6674cde137accdbd87d0`, the release candidate of mhfe-core
0.4.0. Its harness is a program of its own that builds against the crate at that commit and needs
no input file.

## stacks-after-isolation

Whether the engine's threads keep the protection of their stacks when the engine is made after the
process isolated itself, as a program does, and how many threads the engine starts. Linux only:
other systems build it, but the thread count reads `/proc/self/status`.

From the repository root, with the toolchain of `rust-toolchain.toml`:

```sh
m=docs/audits/AUD-013-harnesses/stacks-after-isolation/Cargo.toml
before=$(cargo run -q --locked --manifest-path "$m" -- before)
echo "$before"
cargo run -q --locked --manifest-path "$m" -- after "$before"
cargo run -q --locked --manifest-path "$m" -- threads
```

`before` prints what `NativeArgon2` reports in a process that did not isolate itself:
`locked=true out_of_dumps=true out_of_children=true` under Linux's default lock limit of 8 MiB.
`after` enters `Isolation::enter()`, makes an engine, prints the same with `whole_process=true` in
front, and exits with 1 when it reports less than `before` did; it exits with 0 at `b2be9eb`.
`threads` prints the thread count without an engine and with one: `"1"` and `"9"` at `b2be9eb`,
the main thread, four lanes and the four threads that start and join them (AUD-013-DOC001). Every
mode exits with 2 on a wrong argument.
