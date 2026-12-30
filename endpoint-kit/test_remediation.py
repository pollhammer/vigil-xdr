"""Non-destructive tests for opt-in scanner scope; no actual malware or process signals."""
import os,pathlib,tempfile,unittest
from unittest.mock import patch
from monitor import remediation_scope,quick_scan,stop_verified_processes
class RemediationTests(unittest.TestCase):
    @unittest.skipIf(os.name=="nt" or (hasattr(os,"geteuid") and os.geteuid()==0),"unprivileged POSIX test")
    def test_private_inbox_only_and_confirmed_move(self):
        with tempfile.TemporaryDirectory(dir=".") as name:
            base=pathlib.Path(name).resolve();base.chmod(0o700)
            inbox=base/"scan-inbox";inbox.mkdir(mode=0o700)
            testfile=inbox/"benign-test.txt";testfile.write_text("test data")
            cfg={"scan_path":str(inbox),"remediation_allowed":True}
            with patch("monitor.scanner",return_value="ClamAV"):
                self.assertIsNotNone(remediation_scope(cfg,base))
                self.assertIsNone(remediation_scope(dict(cfg,remediation_allowed=False),base))
                self.assertIsNone(remediation_scope(dict(cfg,scan_path=str(base)),base))
                quarantine=base/"quarantine"
                with patch("monitor.pathlib.Path.is_file",autospec=True,side_effect=lambda path: str(path)=="/usr/bin/clamscan" or path.exists() and not path.is_dir()),patch("monitor.stop_verified_processes",return_value=0),patch("monitor.scanner_run") as run:
                    def simulate(args,timeout,cancel):
                        self.assertIn("--follow-file-symlinks=0",args)
                        self.assertIn("--move="+str(quarantine),args)
                        self.assertEqual(args[-1],str(inbox))
                        testfile.rename(quarantine/testfile.name);return 1
                    run.side_effect=simulate
                    result=quick_scan(cfg,remediate=True,state_dir=base)
                    self.assertEqual(result["status"],"quarantine_reported")
                    self.assertTrue((quarantine/testfile.name).is_file())
            self.assertEqual(stop_verified_processes({},[]),0)
if __name__=="__main__":unittest.main()
