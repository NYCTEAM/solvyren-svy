"""Recompute the winning MX10 ticket from the first R3 isolation run."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from smw_share import compute_certificate


class WinningTicket(unittest.TestCase):
    def test_block_52(self):
        raw = bytes.fromhex("0a744ef05c2bd9aafbc4f4b2a37cbab372499f009d1b94afded141c8de973d6b0c9d6f4486516dd540eadfb50e8434516b66a92b2f995127349ea11cfe04072e01d9d1f2fa1fd1f881188febd12041d4455b50e2fca4ab43b4aa8a582639464b4deed255508d25b58f")
        self.assertEqual(len(raw), 105)
        nonce = int.from_bytes(raw[33:41], "little")
        certificate, score = compute_certificate(raw[1:33].hex(), nonce)
        self.assertEqual(raw.hex(), certificate)
        self.assertLessEqual(int(score, 16), (2**256 - 1) // 4)


if __name__ == "__main__":
    unittest.main()
