"""Small synthetic score tables. No benchmark traffic or private archive required."""
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from swarmguard.experiment import budget_audit as audit


class BudgetAuditTests(unittest.TestCase):
    def test_strict_cutoff_can_leave_budget_unused(self):
        benign = np.array([4., 4., 2., 1.])
        attack = np.array([4., 3., 2.])
        self.assertEqual(audit.evaluate(benign, (benign, attack), 1), (4., 0, 0))
        self.assertEqual(audit.evaluate(benign, (benign, attack), 2), (2., 2, 2))

    def test_out_of_range(self):
        for k in (-1, 2):
            with self.assertRaises(ValueError):
                audit.evaluate(np.array([1., 2.]), (), k)

    def test_transfer_does_not_recalibrate(self):
        b = np.array([4., 3., 2.])
        c = np.array([6., 5., 4.])
        self.assertEqual(audit.evaluate(b, (c, np.array([4.])), 1), (3., 3, 1))

    def test_resampling_is_paired_within_strata(self):
        x = np.arange(60).reshape(3, 20)
        pairs = np.stack([x, x + 100], axis=-1)
        result = audit.resample(pairs, 50, np.random.default_rng(42))
        np.testing.assert_array_equal(result[:, :, 1], result[:, :, 0] + 100)
        np.testing.assert_array_equal(result[:, :, 0] // 20, np.tile(x.ravel() // 20, (50, 1)))

    def test_batched_counts_match_scalar_oracle(self):
        rng = np.random.default_rng(17)
        benign = rng.integers(10, size=(5, 6, 2))
        attack = rng.integers(10, size=(5, 9, 2))
        caps = (0, 1, 3, 5)
        actual = audit.paired_counts(benign, attack, caps)
        for i in range(5):
            for m in range(2):
                b, a = benign[i, :, m], attack[i, :, m]
                for j, k in enumerate(caps):
                    np.testing.assert_array_equal(actual[i, j, :, m], audit.evaluate(b, (b, a), k)[1:])

    def test_identical_methods_have_zero_paired_interval(self):
        values = np.arange(80, dtype=float)
        paired = dict.fromkeys(audit.PAIR, (values, values))
        with patch.object(audit, "REPLICATES", 100):
            results = list(audit.compare("B", paired, np.random.default_rng(12)))
        self.assertEqual(len(results), len(audit.CAPS))
        for row in results:
            self.assertEqual(row["cove_contextual_fp"], row["cap_count"])
            self.assertEqual(row["paired_p025_pp"], 0)
            self.assertEqual(row["paired_p975_pp"], 0)

    def test_duplicate_or_failed_replay_is_rejected(self):
        record = dict(run_id="r", method="m", requests=30, peak_score_difference=0, matches="True")
        for bad in ([record, record], [dict(record, matches="False")]):
            with patch.object(audit, "rows", return_value=bad):
                with self.assertRaisesRegex(ValueError, "Bad replay"):
                    audit.read_study(Path("."), "A")

    def test_missing_horizon_is_rejected(self):
        with patch.object(audit, "rows", return_value=[]):
            with self.assertRaisesRegex(ValueError, "Missing horizon"):
                audit.horizon_counts(Path("."), "A", {"x": 0})
