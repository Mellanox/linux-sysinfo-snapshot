import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "sysinfo-snapshot.py"


def make_port(root, card, port, link_layer):
    port_dir = Path(root) / card / "ports" / str(port)
    port_dir.mkdir(parents=True, exist_ok=True)
    if link_layer is not None:
        (port_dir / "link_layer").write_text(link_layer + "\n")


class IbLinkLayerTest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("sysinfo_snapshot", SCRIPT)
        self.snapshot = importlib.util.module_from_spec(spec)
        with contextlib.redirect_stdout(io.StringIO()):
            spec.loader.exec_module(self.snapshot)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ibdir = Path(self.tmp.name) / "infiniband"
        self.ibdir.mkdir()
        self.snapshot.SYS_IB_DIR = str(self.ibdir)
        self.snapshot.is_ib = 0
        self.snapshot.ib_res = "/usr/sbin/ibnetdiscover"
        self.snapshot.no_ib_flag = False
        self.snapshot.config_file_flag = False
        self.snapshot.generate_config_flag = False
        self.snapshot.path = self.tmp.name + "/"
        self.snapshot.file_name = "out"
        (Path(self.tmp.name) / "out" / "err_messages").mkdir(parents=True)

    def test_eth_only_skips_ibnetdiscover_and_saquery(self):
        for idx in range(4):
            make_port(self.ibdir, "mlx5_%d" % idx, 1, "Ethernet")

        calls = []
        self.snapshot.get_status_output = lambda cmd, *a, **kw: (calls.append(cmd) or (0, ""))

        self.assertFalse(self.snapshot.has_ib_ports())
        self.snapshot.get_installed_cards_ports()
        self.assertEqual(self.snapshot.installed_cards_ports, {})
        self.assertEqual(self.snapshot.active_subnets, {})
        self.assertEqual(calls, [])

        self.snapshot.add_external_file_if_exists("ibnetdiscover", "")
        self.assertEqual(calls, [])
        err_log = (Path(self.tmp.name) / "out" / "err_messages" / "dummy_external_paths").read_text()
        self.assertIn("no InfiniBand ports found", err_log)

        self.snapshot.arrange_server_commands_section = lambda: None
        self.snapshot.arrange_internal_files_section = lambda: None
        self.snapshot.arrange_external_files_section = lambda: None
        self.snapshot.arrange_pcie_debugging_output = lambda: None
        self.snapshot.st_saquery = 0
        self.snapshot.sub_chain_commands = []
        self.snapshot.arrange_dicts()
        self.assertEqual(calls, [])
        self.assertEqual(self.snapshot.st_saquery, 1)
        self.assertIn("perfquery_cards_ports", self.snapshot.sub_chain_commands)
        self.assertIn("ibdiagnet", self.snapshot.sub_chain_commands)

    def test_mixed_and_vpi_only_probe_ib_ports_and_keep_perfquery_intact(self):
        make_port(self.ibdir, "mlx5_0", 1, "Ethernet")
        make_port(self.ibdir, "mlx5_1", 1, "InfiniBand")
        make_port(self.ibdir, "mlx5_1", 2, "Ethernet")
        make_port(self.ibdir, "mlx5_2", 1, "InfiniBand")

        calls = []

        def fake_run(cmd, *a, **kw):
            calls.append(cmd)
            if cmd == "/usr/sbin/ibnetdiscover -C mlx5_1 -P 1":
                return 1, "port down"
            if cmd == "/usr/sbin/ibnetdiscover -C mlx5_2 -P 1":
                return 0, "Switch 0x1"
            if cmd == "/usr/sbin/ibswitches -C mlx5_2 -P 1":
                return 0, "Switch : 0x1 ports 64"
            if cmd.startswith("perfquery "):
                return 0, "ok: " + cmd
            return 0, ""

        self.snapshot.get_status_output = fake_run

        self.assertTrue(self.snapshot.has_ib_ports())
        self.snapshot.get_installed_cards_ports()
        self.assertEqual(
            self.snapshot.installed_cards_ports,
            {"mlx5_1": ["1"], "mlx5_2": ["1"]},
        )
        self.assertEqual(list(self.snapshot.active_subnets.keys()), ["mlx5_2"])
        self.assertNotIn("/usr/sbin/ibnetdiscover -C mlx5_0 -P 1", calls)
        self.assertNotIn("/usr/sbin/ibnetdiscover -C mlx5_1 -P 2", calls)

        perf_out = self.snapshot.perfquery_cards_ports_handler()
        self.assertIn("perfquery --Ca mlx5_1 --Port 1", perf_out)
        self.assertIn("perfquery --Ca mlx5_2 --Port 1", perf_out)
        self.assertNotIn("mlx5_0", perf_out)

    def test_deduplicates_same_subnet_across_ib_ports(self):
        make_port(self.ibdir, "mlx5_0", 1, "InfiniBand")
        make_port(self.ibdir, "mlx5_1", 1, "InfiniBand")
        make_port(self.ibdir, "mlx5_2", 1, "InfiniBand")

        ibswitches_calls = []

        def fake_run(cmd, *a, **kw):
            if cmd.startswith("/usr/sbin/ibnetdiscover "):
                if "mlx5_2" in cmd:
                    return 0, "fabric-B"
                return 0, "fabric-A"
            if cmd.startswith("/usr/sbin/ibswitches "):
                ibswitches_calls.append(cmd)
                return 0, "Switch : 0x1"
            return 0, ""

        self.snapshot.get_status_output = fake_run
        self.snapshot.get_installed_cards_ports()

        self.assertEqual(len(self.snapshot.all_sm_on_fabric), 2)
        self.assertEqual(sorted(self.snapshot.active_subnets.keys()), ["mlx5_0", "mlx5_2"])
        self.assertEqual(len(ibswitches_calls), 2)

    def test_missing_sys_infiniband_or_link_layer_is_safe(self):
        make_port(self.ibdir, "mlx5_0", 1, None)
        (self.ibdir / "broken_entry").write_text("not a dir")
        self.assertEqual(self.snapshot.get_ib_cards_ports(), {})

        missing = os.path.join(self.tmp.name, "does_not_exist")
        self.assertFalse(self.snapshot.has_ib_ports(missing))
        res = self.snapshot.get_installed_cards_ports(missing)
        self.assertIn("does not exist", res)

    def test_generate_config_still_registers_ibnetdiscover_on_eth_only(self):
        make_port(self.ibdir, "mlx5_0", 1, "Ethernet")
        self.snapshot.generate_config_flag = True
        self.snapshot.config_dict = {}
        self.snapshot.add_external_file_if_exists("ibnetdiscover", "")
        self.assertIn("ibnetdiscover", self.snapshot.config_dict)
        self.assertEqual(self.snapshot.config_dict["ibnetdiscover"]["related flag"], "no_ib")

    def test_ib_host_runs_ibnetdiscover_and_saquery_unless_no_ib(self):
        make_port(self.ibdir, "mlx5_0", 1, "InfiniBand")
        calls = []

        def fake_run(cmd, *a, **kw):
            calls.append(cmd)
            return 0, "ibnetdiscover output"

        self.snapshot.get_status_output = fake_run
        self.snapshot.active_subnets = {"mlx5_0": [{"port_num": "1"}]}
        self.snapshot.add_external_file_if_exists("ibnetdiscover", "")
        self.assertIn("/usr/sbin/ibnetdiscover --virt ", calls)
        self.assertIn("/usr/sbin/ibnetdiscover --virt  -p -C mlx5_0 -P 1", calls)

        calls.clear()
        self.snapshot.arrange_server_commands_section = lambda: None
        self.snapshot.arrange_internal_files_section = lambda: None
        self.snapshot.arrange_external_files_section = lambda: None
        self.snapshot.arrange_fabric_commands_section = lambda: calls.append("fabric")
        self.snapshot.arrange_pcie_debugging_output = lambda: None
        self.snapshot.arrange_dicts()
        self.assertEqual(calls, ["saquery 2>/dev/null", "fabric"])

        calls.clear()
        self.snapshot.no_ib_flag = True
        self.snapshot.add_external_file_if_exists("ibnetdiscover", "")
        self.snapshot.arrange_dicts()
        self.assertEqual(calls, [])
        err_log = (Path(self.tmp.name) / "out" / "err_messages" / "dummy_external_paths").read_text()
        self.assertIn("--no_ib flag was provided", err_log)


if __name__ == "__main__":
    unittest.main()
