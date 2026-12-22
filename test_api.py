"""Tests with original bundled media; no outbound requests or third-party extraction."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
os.environ["AUTHORIZED_VIDEO_IDS"] = "AbCdEf12345"
os.environ["ENABLE_YTDLP"] = "true"
os.environ["PUBLIC_BASE_URL"] = "https://example.onrender.com"
os.environ["HOSTED_MEDIA_JSON"] = '{"ZyXwVu98765":{"mp4":"https://media.example/test.mp4"}}'
from fastapi.testclient import TestClient
import main
client=TestClient(main.app)

class ContractTests(unittest.TestCase):
    def test_website(self):
        r=client.get("/")
        self.assertEqual(r.status_code,200)
        self.assertIn("VynaaGrab",r.text)
        self.assertEqual(client.get("/assets/icon.svg").status_code,200)

    def test_health(self):
        d=client.get("/health").json()
        self.assertEqual(d["status"],"ok")
        self.assertTrue(d["demo_available"])

    def test_demo_actual_media(self):
        for fmt,mime in [("mp4","video/mp4"),("mp3","audio/mpeg")]:
            r=client.get("/demo/"+fmt)
            self.assertEqual(r.status_code,200)
            self.assertIn("attachment",r.headers["content-disposition"])
            self.assertEqual(r.headers["content-type"],mime)
            self.assertEqual(r.content,(main.MEDIA_DIR/("demo."+fmt)).read_bytes())
            self.assertGreater(len(r.content),10000)

    def test_inspect_authorized(self):
        r=client.get("/inspect",params={"url":"https://youtu.be/AbCdEf12345"})
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["availableFormats"],["mp4","mp3"])

    def test_inspect_unauthorized(self):
        r=client.get("/inspect",params={"url":"Unknown1234"})
        self.assertEqual(r.json()["availableFormats"],[])
        self.assertEqual(client.get("/download?id=Unknown1234").status_code,403)

    def test_bad_url(self):
        for url in ("https://example.com/watch?v=AbCdEf12345","http://127.0.0.1:8888/","https://youtube.com.evil.example/watch?v=AbCdEf12345"):
            self.assertEqual(client.get("/inspect",params={"url":url}).status_code,400)

    def test_hosted(self):
        r=client.get("/download?id=ZyXwVu98765",follow_redirects=False)
        self.assertEqual(r.status_code,302)
        self.assertEqual(r.headers["location"],"https://media.example/test.mp4")

    def test_local_original(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(main,"MEDIA_DIR",Path(d)):
                source=Path(d)/"Local123456.mp4"
                source.write_bytes(b"owner file")
                r=client.get("/inspect",params={"url":"Local123456"})
                self.assertEqual(r.json()["sources"],{"mp4":"local"})
                r=client.get("/download?id=Local123456")
                self.assertEqual(r.content,b"owner file")

    def test_prepare_and_cleanup(self):
        r=client.post("/download",json={"videoId":"AbCdEf12345","format":"mp3"})
        self.assertEqual(r.json()["url"],"https://example.onrender.com/download?id=AbCdEf12345&format=mp3")
        paths=[]
        def fake(directory,identifier,fmt):
            paths.append(directory)
            p=directory/("media."+fmt)
            p.write_bytes(b"mock")
            return p
        with patch.object(main,"build_media",side_effect=fake):
            r=client.get("/download?id=AbCdEf12345&format=mp3")
            self.assertEqual(r.content,b"mock")
        self.assertFalse(paths[0].exists())

if __name__=="__main__":
    unittest.main()
