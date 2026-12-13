import unittest
from supervise import Health


class Recovery(unittest.TestCase):
    def test_zero_peers(self):
        s = Health(0)
        self.assertIsNone(s.evaluate(5, (4, 700, 698)))
        self.assertIsNone(s.evaluate(64, (0, 700, 698)))
        self.assertIn("zero peers", s.evaluate(65, (0, 700, 698)))

    def test_transient_and_catchup(self):
        s = Health(0)
        for t in range(5, 1200, 5):
            self.assertIsNone(s.evaluate(t, (int(t % 20 == 0), t, 1)))

    def test_rpc_and_stall(self):
        s = Health(0)
        self.assertIsNone(s.evaluate(149, None))
        self.assertIn("RPC", s.evaluate(150, None))
        self.assertIsNone(s.evaluate(180, (1, 20, 18)))
        self.assertIsNone(s.evaluate(479, (1, 20, 19)))
        self.assertIn("progress", s.evaluate(779, (1, 20, 19)))


if __name__ == "__main__":
    unittest.main()
