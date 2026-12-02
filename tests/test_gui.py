"""
Unit tests for netmon.gui (Desktop Tkinter GUI Application).
"""

import unittest
from netmon.config import NetMonConfig
from netmon.mock_proc import MockLinuxProc
from netmon.gui import TK_AVAILABLE

if TK_AVAILABLE:
    import tkinter as tk
    from netmon.gui import NetMonDesktopApp


class TestDesktopGUI(unittest.TestCase):

    def setUp(self):
        if not TK_AVAILABLE:
            self.skipTest("Tkinter not available in this environment")

        self.mock_proc = MockLinuxProc()
        self.config = NetMonConfig(
            proc_path=self.mock_proc.proc_path,
            sys_path=self.mock_proc.sys_path,
            interval=0.5,
            threshold_bytes_sec=10 * 1024 * 1024,
        )

        try:
            self.root = tk.Tk()
            self.root.withdraw()  # Hide window during test execution
            self.app = NetMonDesktopApp(self.root, self.config)
        except Exception as e:
            self.mock_proc.cleanup()
            self.skipTest(f"Tkinter display environment unavailable: {e}")

    def tearDown(self):
        if hasattr(self, "app"):
            self.app.cleanup()
        if hasattr(self, "root"):
            try:
                self.root.destroy()
            except Exception:
                pass
        if hasattr(self, "mock_proc"):
            self.mock_proc.cleanup()

    def test_gui_initialization_and_widgets(self):
        self.assertIsNotNone(self.app.rx_val_lbl)
        self.assertIsNotNone(self.app.tx_val_lbl)
        self.assertIsNotNone(self.app.total_val_lbl)
        self.assertIsNotNone(self.app.chart_canvas)
        self.assertIsNotNone(self.app.iface_tree)
        self.assertIsNotNone(self.app.alerts_tree)

    def test_gui_tick_execution(self):
        self.app._tick()
        rx_text = self.app.rx_val_lbl.cget("text")
        self.assertIn("B/s", rx_text)
        self.assertGreater(len(self.app.history), 0)

    def test_gui_trigger_spike_and_clear(self):
        self.app._trigger_spike()
        self.assertGreater(len(self.app.alerts_tree.get_children()), 0)

        self.app._clear_alerts()
        self.assertEqual(len(self.app.alerts_tree.get_children()), 0)

    def test_gui_toggle_pause(self):
        self.assertFalse(self.app.is_paused)
        self.app._toggle_pause()
        self.assertTrue(self.app.is_paused)
        self.app._toggle_pause()
        self.assertFalse(self.app.is_paused)

    def test_gui_settings_apply(self):
        self.app.entry_thresh.delete(0, "end")
        self.app.entry_thresh.insert(0, "20MB/s")
        self.app._apply_settings(show_dialog=False)
        self.assertEqual(self.app.alerter.thresholds.total_rate_bytes_sec, 20 * 1024 * 1024)

        # Test explicit disable
        self.app.entry_thresh.delete(0, "end")
        self.app.entry_thresh.insert(0, "none")
        self.app._apply_settings(show_dialog=False)
        self.assertIsNone(self.app.alerter.thresholds.total_rate_bytes_sec)

    def test_gui_treeview_updates_existing_rows(self):
        self.app._tick()
        children1 = self.app.iface_tree.get_children()
        self.assertIn("eth0", children1)

        # Second tick should update existing item without changing iid
        self.app._tick()
        children2 = self.app.iface_tree.get_children()
        self.assertIn("eth0", children2)
        self.assertEqual(children1, children2)


if __name__ == "__main__":
    unittest.main()
