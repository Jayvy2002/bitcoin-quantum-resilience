import unittest
from benchmarks.weight_model import estimate


class WeightModelTests(unittest.TestCase):
    def test_known_arithmetic(self):
        r = estimate(2, 2, 64, extra_witness=40, fee_rate=10)
        self.assertEqual(r['stripped_bytes'], 178)
        self.assertEqual(r['witness_bytes'], 210)
        self.assertEqual(r['weight'], 922)
        self.assertEqual(r['vsize'], 231)
        self.assertEqual(r['fee_sats'], 2310)
        self.assertEqual(r['homogeneous_tx_per_block_upper_bound'], 4000000 // 922)

    def test_larger_witness(self):
        a = estimate(1, 1, 64)
        b = estimate(1, 1, 2420, 1312)
        self.assertGreater(b['vsize'], a['vsize'])
        self.assertLess(b['illustrative_tps'], a['illustrative_tps'])

    def test_invalid(self):
        for args in [(0, 1, 64), (253, 1, 64), (1, 1, -1), (1, 1, 1.5), (True, 1, 64)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                estimate(*args)

    def test_oversized(self):
        self.assertEqual(estimate(1, 1, 4_000_000)['illustrative_tps'], 0)
