import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from abiextract import extract, keccak_256, load_abi, main, signature_for


class HashTests(unittest.TestCase):
    def test_transfer_selector(self):
        digest = keccak_256(b'transfer(address,uint256)').hex()
        self.assertEqual(digest[:8], 'a9059cbb')

    def test_transfer_event_topic(self):
        digest = keccak_256(b'Transfer(address,address,uint256)').hex()
        self.assertEqual(
            '0x' + digest,
            '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )


class SignatureTests(unittest.TestCase):
    def test_nested_tuple_array(self):
        inputs = [
            {
                'type': 'tuple[]',
                'components': [
                    {'type': 'uint256'},
                    {'type': 'string'},
                ],
            }
        ]
        self.assertEqual(signature_for('submit', inputs), 'submit((uint256,string)[])')


class ExtractTests(unittest.TestCase):
    def test_skips_constructor(self):
        abi = [
            {'type': 'constructor', 'inputs': [{'type': 'uint256'}]},
            {'type': 'function', 'name': 'ping', 'inputs': []},
        ]
        result = extract(abi)
        self.assertEqual([record.signature for record in result.selectors], ['ping()'])
        self.assertEqual(result.events, [])

    def test_artifact_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps({'abi': [{'type': 'function', 'name': 'ping', 'inputs': []}]}))
            self.assertEqual(load_abi(path)[0]['name'], 'ping')


class CliTests(unittest.TestCase):
    def _abi_file(self, tmp: str) -> Path:
        path = Path(tmp) / 'token.abi.json'
        path.write_text(
            json.dumps(
                [
                    {
                        'type': 'function',
                        'name': 'transfer',
                        'inputs': [
                            {'type': 'address'},
                            {'type': 'uint256'},
                        ],
                    }
                ]
            )
        )
        return path

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._abi_file(tmp)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = main([str(path), '--selectors', '--json'])
            self.assertEqual(code, 0)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload['selectors'][0]['selector'], 'a9059cbb')

    def test_sqlite_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._abi_file(tmp)
            database = Path(tmp) / 'cache.db'
            self.assertEqual(main([str(path), '--sqlite', str(database)]), 0)
            self.assertTrue(database.exists())
            self.assertEqual(main([str(path), '--sqlite', str(database), '--backup']), 0)
            self.assertTrue(Path(str(database) + '.bak').exists())
            connection = sqlite3.connect(database)
            try:
                count = connection.execute('SELECT COUNT(*) FROM selectors').fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(count, 1)
