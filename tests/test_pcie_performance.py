import contextlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "sysinfo-snapshot.py"
A = "0000:81:00.0"
B = "0001:81:00.0"
CARD_A = A + " Ethernet controller: Mellanox Technologies [ConnectX-7]"
CARD_B = B + " Ethernet controller: Mellanox Technologies [ConnectX-8]"


class PciePerformanceTest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("sysinfo_snapshot", SCRIPT)
        self.snapshot = importlib.util.module_from_spec(spec)
        with contextlib.redirect_stdout(io.StringIO()):
            spec.loader.exec_module(self.snapshot)
        self.snapshot.init_status_dict()
        self.queries = []
        self.debug = {}
        self.snapshot.add_output_to_pcie_debug_dict = self.debug.__setitem__
        self.snapshot.general_fw_command_output = self.firmware_query

    def firmware_query(self, command, bdf):
        self.queries.append((command, bdf))
        if bdf == A:
            return 1, "Firmware query failed", "flint"
        return 0, "FW Version: 1.2.3\nPSID: MT_0001", "flint"

    def collect(self, details, cards=CARD_A + "\n" + CARD_B, details_status=0):
        def get_output(command):
            if command == "lspci -D -d 15b3:":
                return 0, cards
            self.assertEqual(command, "lspci -D -d 15b3: -vvv")
            return details_status, details

        self.snapshot.get_status_output = get_output
        with contextlib.redirect_stdout(io.StringIO()):
            self.snapshot.performance_lspci()
        return self.snapshot.pci_devices

    def test_missing_or_duplicate_details_are_not_assigned_to_other_devices(self):
        a, b = self.collect(
            CARD_B + " PCIeGen 6]\n"
            + "\tLnkCap: Speed 64GT/s, Width x16\n"
            + "\tLnkSta: Speed 32GT/s, Width x8 (downgraded)\n"
            + "\tLnkSta: Speed 64GT/s, Width x16\n"
            + "\tMaxPayload 256 bytes, MaxReadReq 512 bytes\n\n"
            + "0002:81:00.0 Ethernet controller: Extra PCIeGen 7\n"
            + "\tLnkSta: Speed 128GT/s, Width x16\n"
            + CARD_A + " PCIeGen\n\tCapabilities: <access denied>"
        )
        self.assertEqual((a["desired_gen"], a["current_gen"], a["status"]), ("N/A", "N/A", "N/A"))
        self.assertEqual((b["desired_gen"], b["current_gen"], b["current_width"]), (6.0, 5, 8.0))
        self.assertEqual((b["current_payload_size"], b["current_max_read_request"]), (256.0, 512.0))
        self.assertEqual((b["current_fw"], b["psid"], b["status"]), ("1.2.3", "MT_0001", "Warning"))
        self.assertEqual(self.queries, [("fwflint_q", A), ("fwflint_q", B)])
        self.assertEqual(self.debug["devices_information"][0]["psid"], "MT_0001")
        html = io.StringIO()
        self.snapshot.html2_write_lspci(html)
        self.assertIn("Desired PCIe Generation: N/A", html.getvalue())
        self.assertIn("Desired PCIe Generation: 6", html.getvalue())
        self.assertIn("Desired Width: N/A", html.getvalue())

    def test_select_device_by_full_address(self):
        self.snapshot.device_filter = B
        devices = self.collect(CARD_A + " PCIeGen 5\n" + CARD_B + " PCIeGen 6")
        self.assertFalse(self.snapshot.direct)
        self.assertEqual([(d["device"], d["desired_gen"]) for d in devices], [(B, 6.0)])
        self.assertEqual(self.queries, [("fwflint_q", B)])

    def test_interfaces_keep_domain_and_allow_missing_devices(self):
        self.snapshot.interfaces_flag = True
        self.snapshot.specific_pci_devices = [B, "0002:81:00.0"]
        devices = self.collect(CARD_B + " PCIeGen 6\n" + CARD_A + " PCIeGen 5")
        self.assertEqual([(d["device"], d["desired_gen"]) for d in devices], [(B, 6.0)])

    def test_interface_option_accepts_short_and_full_addresses(self):
        self.snapshot.get_mst_status_grep = lambda **_: (1, "")
        self.snapshot.ibdev2pcidev_handler = lambda: ""

        def get_output(command):
            return (0, CARD_A + "\n" + CARD_B) if command.startswith("lspci") else (1, "")

        self.snapshot.get_status_output = get_output
        with contextlib.redirect_stdout(io.StringIO()):
            self.snapshot.parse_interfaces_handler("81:00.0," + B)
        self.assertEqual(self.snapshot.specific_pci_devices, [A, B])

    def test_missing_tools_or_devices_return_diagnostics(self):
        self.assertEqual(self.collect("", cards=""), [])
        self.assertIn("no Mellanox cards", self.snapshot.perf_val_dict["PCI Configurations"])
        self.snapshot.direct = False
        self.collect("lspci: permission denied", details_status=1)
        self.assertTrue(self.snapshot.direct)
        self.assertIn("permission denied", self.snapshot.perf_val_dict["PCI Configurations"])

    def test_healthy_link_does_not_warn_when_only_generation_label_is_missing(self):
        card, = self.collect(
            CARD_B + "\n\tLnkCap: Speed 32GT/s, Width x16\n"
            + "\tLnkSta: Speed 32GT/s, Width x16\n"
            + "\tMaxPayload 256 bytes, MaxReadReq 512 bytes",
            cards=CARD_B,
        )
        self.assertEqual((card["desired_gen"], card["current_gen"], card["status"]), ("N/A", 5, "OK"))

    def test_performance_table_survives_missing_data_with_check_fw(self):
        def get_output(command, timeout="10"):
            if command == "lspci -D -d 15b3:":
                return 0, CARD_A + "\n" + CARD_B
            if command.startswith("mlxfwmanager"):
                self.assertEqual((command, timeout), ("mlxfwmanager --online-query-psid MT_0001", "30"))
                return 0, "FW             1.2.4\n"
            self.assertEqual(command, "lspci -D -d 15b3: -vvv")
            return 0, CARD_A + "\n\tCapabilities: <access denied>\n" + CARD_B + " PCIeGen 6.0"

        self.snapshot.check_fw_flag = True
        self.snapshot.get_status_output = get_output
        self.snapshot.is_command_allowed = lambda command, *_: command in (
            "performance_lspci", "mlxfwmanager --online-query-psid"
        )
        self.snapshot.generate_perf_table()
        a, b = self.snapshot.pci_devices
        self.assertEqual(a["status"], "N/A")
        self.assertEqual(b["status"], "Warning")
        self.assertIn("is not latest - 1.2.4", b["current_fw"])

    @unittest.skipUnless(shutil.which("lspci"), "requires pciutils")
    def test_real_pciutils_output_from_config_dump(self):
        # Put the PCIe capability at 0x80 to exercise the real decoder without NIC hardware.
        config = bytearray(256)
        config[:4] = bytes.fromhex("b3 15 23 10")
        config[6], config[11], config[0x34] = 0x10, 0x02, 0x80
        config[0x80:0x84] = bytes.fromhex("10 00 02 00")
        config[0x88:0x8A] = (0x2020).to_bytes(2, "little")
        config[0x8C:0x90] = (5 | (16 << 4)).to_bytes(4, "little")
        config[0x92:0x94] = (4 | (8 << 4)).to_bytes(2, "little")
        with tempfile.TemporaryDirectory() as folder:
            dump = Path(folder) / "pci.dump"
            dump.write_text(CARD_A + "\n" + "\n".join(
                "%02x: %s" % (offset, config[offset:offset + 16].hex(" "))
                for offset in range(0, len(config), 16)
            ) + "\n")
            output = subprocess.check_output(["lspci", "-F", str(dump), "-D", "-vvv"], text=True)
        card, = self.collect(output, cards=CARD_A)
        self.assertEqual((card["desired_speed"], card["current_speed"]), (32.0, 16.0))
        self.assertEqual((card["desired_width"], card["current_width"], card["current_gen"]), (16.0, 8.0, 4))
        self.assertEqual((card["current_payload_size"], card["current_max_read_request"]), (256.0, 512.0))
        self.assertEqual(card["status"], "Warning")


if __name__ == "__main__":
    unittest.main()
