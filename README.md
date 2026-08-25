# abiextract-cli

`abiextract` reads a contract ABI JSON file and prints Ethereum function selectors and event topics. It is a small stdlib-only CLI for inspecting an ABI without a web3 dependency.

## Quick start

```sh
python abiextract.py token.abi.json --selectors
```

The ABI can be a plain JSON array or an artifact object with an `abi` key.

## Flags

| Flag | Meaning |
| --- | --- |
| `abi` | Path to the ABI JSON file. |
| `--selectors` | Print function selectors. |
| `--events` | Print event topic hashes. |
| `--json` | Emit machine-readable JSON. |
| `--sqlite PATH` | Store results in a SQLite database. |
| `--backup` | Copy an existing SQLite database to `PATH.bak` before writing. |

With neither `--selectors` nor `--events`, both sections are printed. `--backup` requires `--sqlite`.

| Exit code | Meaning |
| --- | --- |
| `0` | ABI parsed and output written. |
| `2` | Bad path, invalid JSON, or invalid ABI shape. |

## Example input

```json
[
  {"type": "function", "name": "transfer", "inputs": [{"type": "address"}, {"type": "uint256"}]},
  {"type": "event", "name": "Transfer", "inputs": [{"type": "address"}, {"type": "address"}, {"type": "uint256"}]}
]
```

## Example output

```text
selectors:
  transfer(address,uint256) -> a9059cbb
events:
  Transfer(address,address,uint256) -> 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
```

## SQLite cache

`--sqlite cache.db` writes `selectors` and `events` tables keyed by signature. Re-running updates matching rows. Add `--backup` to keep the previous database as `cache.db.bak`.

## Tests

```sh
python -m unittest discover -s tests -v
```
