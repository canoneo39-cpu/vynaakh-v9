"""Local integration tests: SQLite is explicit dev-only; no external DB needed."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

class MemberTests(unittest.TestCase):
    def test_invite_lifecycle(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {
            "LICENSE_DATABASE_URL": "sqlite:///"+str(Path(d)/"test.db"),
            "LICENSE_LOCAL_TEST":"true",
            "LICENSE_OWNER_PASSWORD":"test-owner-password-very-long-123",
        }):
            import membership
            from main import app
            c=TestClient(app)
            self.assertEqual(c.get("/health").status_code,200)
            self.assertEqual(c.get("/license/health").status_code,200)
            self.assertEqual(c.get("/license/app").status_code,401)
            self.assertEqual(c.get("/license/owner/keys").status_code,401)
            self.assertEqual(c.post("/license/owner/login",json={"password":"bad"}).status_code,401)
            owner=c.post("/license/owner/login",json={"password":os.environ["LICENSE_OWNER_PASSWORD"]}).json()["token"]
            h={"Authorization":"Bearer "+owner}
            t=membership.now()
            r=c.post("/license/owner/keys",json={"label":"daily2","duration":1,"unit":"days"},headers=h)
            self.assertEqual(r.status_code,200,r.text);daily=r.json()
            life=c.post("/license/owner/keys",json={"label":"owner","duration":1,"unit":"lifetime"},headers=h).json()
            dev="a"*48;other="b"*48
            with patch.object(membership,"now",return_value=t):
                a=c.post("/license/activate",json={"key":daily["key"],"device":dev})
                self.assertEqual(a.status_code,200,a.text);a=a.json()
                self.assertEqual(a["expires_at"],t+86400);self.assertEqual(a["offline_until"],t+86400)
                ah={"Authorization":"Bearer "+a["token"]}
                self.assertEqual(c.get("/license/app",headers=ah).status_code,200)
                self.assertIn('id="playerDock"',c.get("/license/app",headers=ah).text)
                self.assertEqual(c.get("/license/app",headers=ah).headers["cache-control"],"no-store, private")
                self.assertEqual(c.post("/license/activate",json={"key":daily["key"],"device":other}).status_code,409)
                l=c.post("/license/activate",json={"key":life["key"],"device":dev}).json()
                self.assertIsNone(l["expires_at"]);self.assertEqual(l["offline_until"],t+86400)
                lh={"Authorization":"Bearer "+l["token"]}
                self.assertEqual(c.get("/license/session",headers=lh).status_code,200)
                rows=c.get("/license/owner/keys",headers=h).json()["keys"]
                self.assertFalse(any("key_hash" in x or "key" in x for x in rows))
                # Revocation removes all active sessions, and restore requires reactivation.
                self.assertEqual(c.post("/license/owner/keys/"+life["id"]+"/revoke",headers=h).status_code,200)
                self.assertEqual(c.get("/license/session",headers=lh).status_code,401)
                self.assertEqual(c.post("/license/activate",json={"key":life["key"],"device":dev}).status_code,401)
                self.assertEqual(c.post("/license/owner/keys/"+life["id"]+"/restore",headers=h).status_code,200)
                self.assertEqual(c.post("/license/owner/keys/"+life["id"]+"/reset-device",headers=h).status_code,200)
                self.assertEqual(c.post("/license/activate",json={"key":life["key"],"device":other}).status_code,200)
                # Renew route works; renewing invalidates current session and changes expiry.
                rr=c.post("/license/owner/keys/"+daily["id"]+"/renew",headers=h,json={"duration":1,"unit":"weeks"})
                self.assertEqual(rr.status_code,200,rr.text)
                self.assertEqual(c.get("/license/session",headers=ah).status_code,401)
                a2=c.post("/license/activate",json={"key":daily["key"],"device":dev}).json()
                self.assertEqual(a2["expires_at"],t+7*86400)
                ah2={"Authorization":"Bearer "+a2["token"]}
            with patch.object(membership,"now",return_value=t+7*86400):
                self.assertEqual(c.get("/license/session",headers=ah2).status_code,401)
            # Reopen database across requests; secrets not persisted in plaintext.
            self.assertNotIn(daily["key"].encode(),Path(d,"test.db").read_bytes())
            self.assertNotIn(life["key"].encode(),Path(d,"test.db").read_bytes())
            self.assertNotIn(owner.encode(),Path(d,"test.db").read_bytes())
            origin="https://vynaakh-v9.netlify.app"
            pre=c.options("/license/activate",headers={"Origin":origin,"Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"authorization,content-type"})
            self.assertEqual(pre.status_code,200);self.assertEqual(pre.headers["access-control-allow-origin"],origin)

    def test_calendar(self):
        import membership
        from datetime import datetime, timezone
        t=int(datetime(2024,1,31,tzinfo=timezone.utc).timestamp())
        self.assertEqual(datetime.fromtimestamp(membership.expires_from(t,1,"months"),timezone.utc).day,29)
        self.assertIsNone(membership.expires_from(t,1,"lifetime"))

if __name__=="__main__":unittest.main()
