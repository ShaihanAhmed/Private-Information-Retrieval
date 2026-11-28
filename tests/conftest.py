import os, sys, tempfile
os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ["SECRET_KEY"] = "test-secret"
os.environ["KEY_PASSPHRASE"] = "test-pass"
os.environ["DEMO_MODE"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
