"""Unit tests for AegisPulse backend."""

import json
import unittest

import lambda_function as lf


class TestAegisPulseBackend(unittest.TestCase):
    """Verify core auth, token, and health route behavior."""

    def test_password_hash_and_verify(self):
        pwd_hash, salt_hex = lf.hash_password("S3cur3!Pass")
        self.assertTrue(lf.verify_password("S3cur3!Pass", pwd_hash, salt_hex))
        self.assertFalse(lf.verify_password("WrongPass", pwd_hash, salt_hex))

    def test_token_sign_and_verify(self):
        token = lf.create_token("alice", "admin")
        payload = lf.verify_token(f"Bearer {token}")
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "alice")
        self.assertEqual(payload["role"], "admin")
        self.assertIsNone(lf.verify_token("Bearer tampered.token"))

    def test_health_endpoint(self):
        event = {"requestContext": {"http": {"method": "GET"}}, "rawPath": "/health"}
        resp = lf.lambda_handler(event, None)
        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "HEALTHY")


if __name__ == "__main__":
    unittest.main()
