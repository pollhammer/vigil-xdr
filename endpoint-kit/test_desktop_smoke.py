"""Cross-platform read-only inventory smoke test. Never changes service or firewall."""
import json,ssl,platform,tempfile,unittest,pathlib
from monitor import Monitor,VERSION,integrity_digest
from agent_update import build_bundle,inspect_bundle
class DesktopSmoke(unittest.TestCase):
    def test_inventory_and_fixed_package(self):
        with tempfile.TemporaryDirectory(dir=".") as name:
            m=Monitor({},pathlib.Path(name));d=m.collect_inventory()
            self.assertEqual(d["version"],VERSION)
            self.assertIsInstance(d["inventory"]["cores"],int)
            self.assertGreater(d["inventory"]["cores"],0)
            self.assertEqual(len(integrity_digest()),64)
            self.assertIsInstance(d["processes"],list)
            json.dumps(d,allow_nan=False)
            # Validates package format only; desktop remote rollout stays disabled.
            raw=build_bundle(pathlib.Path(__file__).parent,VERSION,"0"*40)
            self.assertTrue(raw)
            print("Host:",platform.system(),"OpenSSL:",ssl.OPENSSL_VERSION)
            print("Inventory checks complete; no desktop service, signature or remote updater qualification.")
if __name__=="__main__":unittest.main()
