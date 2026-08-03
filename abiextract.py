import argparse
import json
import shutil
import sqlite3
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

MASK = (1 << 64) - 1
ROUND_CONSTANTS = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
]
ROTATION = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rol(value: int, shift: int) -> int:
    if shift == 0:
        return value & MASK
    return ((value << shift) | (value >> (64 - shift))) & MASK


def keccak_f(state: list[int]) -> None:
    for constant in ROUND_CONSTANTS:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], ROTATION[x][y])
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= constant


def keccak_256(data: bytes) -> bytes:
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for index in range(rate // 8):
            lane = int.from_bytes(block[index * 8 : (index + 1) * 8], 'little')
            state[index] ^= lane
        keccak_f(state)
    output = bytearray()
    while len(output) < 32:
        for index in range(rate // 8):
            output.extend(state[index].to_bytes(8, 'little'))
        if len(output) < 32:
            keccak_f(state)
    return bytes(output[:32])


@dataclass(frozen=True)
class SelectorRecord:
    signature: str
    selector: str


@dataclass(frozen=True)
class EventRecord:
    signature: str
    topic: str


@dataclass
class ExtractionResult:
    selectors: list[SelectorRecord] = field(default_factory=list)
    events: list[EventRecord] = field(default_factory=list)


def _canonical_type(param: dict) -> str:
    type_name = str(param.get('type', ''))
    if type_name.startswith('tuple'):
        suffix = type_name[5:]
        components = param.get('components', [])
        inner = ','.join(_canonical_type(component) for component in components)
        return f'({inner}){suffix}'
    return type_name


def signature_for(name: str, inputs: list[dict]) -> str:
    return f"{name}({','.join(_canonical_type(item) for item in inputs)})"


def extract(abi: list[dict]) -> ExtractionResult:
    result = ExtractionResult()
    for item in abi:
        if not isinstance(item, dict):
            continue
        kind = item.get('type')
        name = item.get('name')
        if not name or kind not in {'function', 'event'}:
            continue
        signature = signature_for(str(name), item.get('inputs', []))
        digest = keccak_256(signature.encode('utf-8')).hex()
        if kind == 'function':
            result.selectors.append(SelectorRecord(signature, digest[:8]))
        else:
            result.events.append(EventRecord(signature, '0x' + digest))
    return result


def load_abi(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding='utf-8'))
    if isinstance(payload, dict) and 'abi' in payload:
        payload = payload['abi']
    if not isinstance(payload, list):
        raise ValueError('ABI must be a JSON array or an object with an abi array')
    return [item for item in payload if isinstance(item, dict)]


def persist_sqlite(path: Path, result: ExtractionResult, backup: bool) -> None:
    if backup and path.exists():
        shutil.copy2(path, path.with_name(path.name + '.bak'))
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            'CREATE TABLE IF NOT EXISTS selectors (signature TEXT PRIMARY KEY, selector TEXT NOT NULL)'
        )
        connection.execute(
            'CREATE TABLE IF NOT EXISTS events (signature TEXT PRIMARY KEY, topic TEXT NOT NULL)'
        )
        connection.executemany(
            'INSERT OR REPLACE INTO selectors(signature, selector) VALUES(?, ?)',
            [(record.signature, record.selector) for record in result.selectors],
        )
        connection.executemany(
            'INSERT OR REPLACE INTO events(signature, topic) VALUES(?, ?)',
            [(record.signature, record.topic) for record in result.events],
        )
        connection.commit()
    finally:
        connection.close()


def format_text(result: ExtractionResult, show_selectors: bool, show_events: bool) -> str:
    lines: list[str] = []
    if show_selectors:
        lines.append('selectors:')
        if result.selectors:
            lines.extend(f'  {record.signature} -> {record.selector}' for record in result.selectors)
        else:
            lines.append('  (none)')
    if show_events:
        lines.append('events:')
        if result.events:
            lines.extend(f'  {record.signature} -> {record.topic}' for record in result.events)
        else:
            lines.append('  (none)')
    return '\n'.join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='abiextract',
        description='Extract function selectors and event topics from an ABI JSON file.',
    )
    parser.add_argument('abi', type=Path, help='path to the ABI JSON file')
    parser.add_argument('--selectors', action='store_true', help='print function selectors')
    parser.add_argument('--events', action='store_true', help='print event topics')
    parser.add_argument('--json', action='store_true', help='emit JSON instead of text')
    parser.add_argument('--sqlite', type=Path, help='store results in a SQLite database')
    parser.add_argument('--backup', action='store_true', help='keep an existing SQLite database as .bak')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.backup and not args.sqlite:
        parser.error('--backup requires --sqlite')
    try:
        result = extract(load_abi(args.abi))
        if args.sqlite:
            persist_sqlite(args.sqlite, result, args.backup)
        show_selectors = args.selectors or not (args.selectors or args.events)
        show_events = args.events or not (args.selectors or args.events)
        if args.json:
            payload = {
                'selectors': [asdict(record) for record in result.selectors] if show_selectors else [],
                'events': [asdict(record) for record in result.events] if show_events else [],
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(format_text(result, show_selectors, show_events))
        return 0
    except (OSError, ValueError) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
