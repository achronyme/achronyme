# Native callable registry

This table is generated from the canonical `BuiltinRegistry`. Do not edit it by hand.

| Name | Arity | Context | Effects | Capabilities |
| --- | ---: | --- | --- | --- |
| `print` | `variadic` | `host` | `io.console` | `console.write` |
| `typeof` | `1` | `host` | `pure` | `none` |
| `time` | `0` | `host` | `io.clock` | `clock` |
| `proof_json` | `1` | `host` | `pure` | `none` |
| `proof_public` | `1` | `host` | `pure` | `none` |
| `proof_vkey` | `1` | `host` | `pure` | `none` |
| `verify_proof` | `1` | `host` | `verify` | `none` |
| `gc_stats` | `0` | `host` | `pure` | `none` |
| `bigint256` | `1` | `host` | `pure` | `none` |
| `bigint512` | `1` | `host` | `pure` | `none` |
| `from_bits` | `2` | `host` | `pure` | `none` |
| `poseidon` | `2` | `host+prove/circuit` | `pure` | `none` |
| `poseidon_many` | `variadic` | `host+prove/circuit` | `pure` | `none` |
| `assert` | `1` | `host+prove/circuit` | `pure` | `none` |
| `mux` | `3` | `host+prove/circuit` | `pure` | `none` |
| `range_check` | `2` | `prove/circuit` | `circuit` | `none` |
| `merkle_verify` | `4` | `prove/circuit` | `circuit` | `none` |
| `len` | `1` | `prove/circuit` | `circuit` | `none` |
| `assert_eq` | `2..=3` | `prove/circuit` | `circuit` | `none` |
| `int_div` | `3` | `prove/circuit` | `circuit` | `none` |
| `int_mod` | `3` | `prove/circuit` | `circuit` | `none` |
| `parse_int` | `1` | `host` | `pure` | `none` |
| `join` | `2` | `host` | `pure` | `none` |
| `read_line` | `0` | `host` | `io.console` | `console.read` |
| `read_file` | `1` | `host` | `io.file` | `file.read` |
| `write_file` | `2` | `host` | `io.file` | `file.write` |
