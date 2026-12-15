from __future__ import annotations

import os
import unittest

from portico_slice_auth import (
    BFF_MAX_SKEW_SECS,
    DEFAULT_BFF_SIGNING_SECRET,
    PorticoIdentity,
    bff_signature_required,
    bff_signing_secret,
    canonical_bff_message,
    parse_portico_identity,
    sign_bff_headers,
    verify_bff_signature,
)


class PorticoSliceAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_secret = os.environ.get("PORTICO_BFF_SIGNING_SECRET")
        self._orig_verify = os.environ.get("PORTICO_VERIFY_BFF_SIGNATURE")
        os.environ.pop("PORTICO_BFF_SIGNING_SECRET", None)
        os.environ.pop("PORTICO_VERIFY_BFF_SIGNATURE", None)

    def tearDown(self) -> None:
        if self._orig_secret is None:
            os.environ.pop("PORTICO_BFF_SIGNING_SECRET", None)
        else:
            os.environ["PORTICO_BFF_SIGNING_SECRET"] = self._orig_secret
        if self._orig_verify is None:
            os.environ.pop("PORTICO_VERIFY_BFF_SIGNATURE", None)
        else:
            os.environ["PORTICO_VERIFY_BFF_SIGNATURE"] = self._orig_verify

    def test_valid_sign_and_verify_roundtrip(self) -> None:
        base_headers = {
            "X-Portico-Principal": "alice",
            "X-Portico-Display-Name": "Alice Chen",
            "X-Portico-Role": "Data Owner",
            "X-Portico-Rls-Venue": "",
            "X-Portico-Can-Write": "true",
            "X-Portico-Actor": "agent:copilot",
            "X-Portico-Subject": "user:alice",
            "X-Portico-Delegation": "dlg-42",
        }
        now = 1_700_000_000
        signed = sign_bff_headers("POST", "/notes?symbol=NVDA", base_headers, timestamp=now)
        self.assertEqual(signed["X-Portico-Timestamp"], str(now))
        self.assertTrue(signed["X-Portico-Signature"].startswith("v1="))
        # Input dict must not be mutated in place
        self.assertNotIn("X-Portico-Signature", base_headers)

        # Query string is ignored in canonical path
        err = verify_bff_signature("POST", "/notes", signed, now_unix=now + 10)
        self.assertIsNone(err)

        # Canonical payload format check
        canonical = canonical_bff_message(timestamp=now, method="post", path="/notes?foo=bar", headers=signed)
        self.assertEqual(
            canonical,
            "\n".join(
                [
                    "v1",
                    str(now),
                    "POST",
                    "/notes",
                    "alice",
                    "Alice Chen",
                    "Data Owner",
                    "",
                    "true",
                    "agent:copilot",
                    "user:alice",
                    "dlg-42",
                ]
            ),
        )

    def test_tampered_headers_and_method_or_path_rejected(self) -> None:
        now = 1_700_000_100
        signed = sign_bff_headers(
            "POST",
            "/notes",
            {
                "X-Portico-Principal": "bob",
                "X-Portico-Display-Name": "Bob Rivera",
                "X-Portico-Role": "Data Consumer",
                "X-Portico-Rls-Venue": "IEX",
                "X-Portico-Can-Write": "false",
            },
            timestamp=now,
        )

        # Tamper can-write
        tampered_write = dict(signed, **{"X-Portico-Can-Write": "true"})
        err = verify_bff_signature("POST", "/notes", tampered_write, now_unix=now)
        self.assertIsNotNone(err)
        self.assertIn("mismatch", err)

        # Tamper RLS venue
        tampered_rls = dict(signed, **{"X-Portico-Rls-Venue": ""})
        err_rls = verify_bff_signature("POST", "/notes", tampered_rls, now_unix=now)
        self.assertIsNotNone(err_rls)
        self.assertIn("mismatch", err_rls)

        # Tamper HTTP method
        err_method = verify_bff_signature("GET", "/notes", signed, now_unix=now)
        self.assertIsNotNone(err_method)
        self.assertIn("mismatch", err_method)

        # Tamper path
        err_path = verify_bff_signature("POST", "/alerts/ALT-901/ack", signed, now_unix=now)
        self.assertIsNotNone(err_path)
        self.assertIn("mismatch", err_path)

        # Wrong secret
        err_secret = verify_bff_signature("POST", "/notes", signed, now_unix=now, secret=b"wrong-secret")
        self.assertIsNotNone(err_secret)
        self.assertIn("mismatch", err_secret)

    def test_expired_and_future_timestamps_rejected(self) -> None:
        now = 1_700_000_500
        signed = sign_bff_headers("GET", "/fragment", {"X-Portico-Principal": "alice"}, timestamp=now)

        # At boundary (+/- BFF_MAX_SKEW_SECS) still valid
        self.assertIsNone(verify_bff_signature("GET", "/fragment", signed, now_unix=now + BFF_MAX_SKEW_SECS))
        self.assertIsNone(verify_bff_signature("GET", "/fragment", signed, now_unix=now - BFF_MAX_SKEW_SECS))

        # Past skew window -> rejected
        expired_err = verify_bff_signature("GET", "/fragment", signed, now_unix=now + BFF_MAX_SKEW_SECS + 1)
        self.assertIsNotNone(expired_err)
        self.assertIn("window", expired_err)

        # Future skew window -> rejected
        future_err = verify_bff_signature("GET", "/fragment", signed, now_unix=now - BFF_MAX_SKEW_SECS - 1)
        self.assertIsNotNone(future_err)
        self.assertIn("window", future_err)

        # Non-numeric timestamp -> rejected
        bad_ts = dict(signed, **{"X-Portico-Timestamp": "not-a-timestamp"})
        bad_ts_err = verify_bff_signature("GET", "/fragment", bad_ts, now_unix=now)
        self.assertIsNotNone(bad_ts_err)
        self.assertIn("invalid X-Portico-Timestamp", bad_ts_err)

    def test_missing_headers_and_bad_prefix_rejected(self) -> None:
        now = 1_700_000_900
        signed = sign_bff_headers("GET", "/fragment", {"X-Portico-Principal": "alice"}, timestamp=now)

        # Missing both
        missing_both = verify_bff_signature("GET", "/fragment", {"X-Portico-Principal": "alice"}, now_unix=now)
        self.assertIsNotNone(missing_both)
        self.assertIn("missing X-Portico-Timestamp or X-Portico-Signature", missing_both)

        # Missing signature
        no_sig = {k: v for k, v in signed.items() if k != "X-Portico-Signature"}
        self.assertIsNotNone(verify_bff_signature("GET", "/fragment", no_sig, now_unix=now))

        # Missing timestamp
        no_ts = {k: v for k, v in signed.items() if k != "X-Portico-Timestamp"}
        self.assertIsNotNone(verify_bff_signature("GET", "/fragment", no_ts, now_unix=now))

        # Bad signature prefix
        bad_prefix = dict(signed, **{"X-Portico-Signature": "v2=deadbeef"})
        prefix_err = verify_bff_signature("GET", "/fragment", bad_prefix, now_unix=now)
        self.assertIsNotNone(prefix_err)
        self.assertIn("v1=", prefix_err)

    def test_case_insensitive_header_lookup(self) -> None:
        now = 1_700_001_000
        signed = sign_bff_headers(
            "GET",
            "/fragment",
            {
                "x-portico-principal": "carol",
                "X-PORTICO-DISPLAY-NAME": "Carol Vance",
                "x-Portico-Role": "Governance Admin",
                "x-portico-rls-venue": "NYSE",
                "X-PORTICO-CAN-WRITE": "TRUE",
                "x-portico-actor": "agent:auditor",
                "x-portico-subject": "user:carol",
                "x-portico-delegation": "dlg-99",
            },
            timestamp=now,
        )
        # Convert all header names to lowercase as HTTP/2 / reverse proxies do
        lowered = {k.lower(): v for k, v in signed.items()}
        self.assertIsNone(verify_bff_signature("GET", "/fragment", lowered, now_unix=now))

        ident = parse_portico_identity(lowered)
        self.assertEqual(
            ident,
            PorticoIdentity(
                principal="carol",
                display_name="Carol Vance",
                role="Governance Admin",
                rls_venue="NYSE",
                can_write=True,
                actor="agent:auditor",
                subject="user:carol",
                delegation="dlg-99",
            ),
        )
        self.assertEqual(ident.role_badge, "Governance Admin")

    def test_parse_portico_identity_defaults_and_read_only(self) -> None:
        default_ident = parse_portico_identity({})
        self.assertEqual(default_ident.principal, "anonymous")
        self.assertEqual(default_ident.display_name, "anonymous")
        self.assertEqual(default_ident.role, "Data Owner")
        self.assertEqual(default_ident.rls_venue, "")
        self.assertTrue(default_ident.can_write)
        self.assertEqual(default_ident.actor, "")
        self.assertEqual(default_ident.subject, "")
        self.assertEqual(default_ident.delegation, "")

        ro_ident = parse_portico_identity({"X-Portico-Principal": "bob", "X-Portico-Can-Write": "false"})
        self.assertEqual(ro_ident.principal, "bob")
        self.assertEqual(ro_ident.display_name, "bob")
        self.assertFalse(ro_ident.can_write)

    def test_env_secret_and_verification_toggle(self) -> None:
        self.assertEqual(bff_signing_secret(), DEFAULT_BFF_SIGNING_SECRET.encode("utf-8"))
        self.assertTrue(bff_signature_required())

        os.environ["PORTICO_BFF_SIGNING_SECRET"] = "custom-rotation-secret"
        self.assertEqual(bff_signing_secret(), b"custom-rotation-secret")
        now = 1_700_002_000
        signed = sign_bff_headers("GET", "/fragment", {"X-Portico-Principal": "alice"}, timestamp=now)
        self.assertIsNone(verify_bff_signature("GET", "/fragment", signed, now_unix=now))
        # Fails against default secret
        self.assertIsNotNone(
            verify_bff_signature(
                "GET",
                "/fragment",
                signed,
                now_unix=now,
                secret=DEFAULT_BFF_SIGNING_SECRET.encode("utf-8"),
            )
        )

        os.environ["PORTICO_VERIFY_BFF_SIGNATURE"] = "false"
        self.assertFalse(bff_signature_required())
        self.assertIsNone(verify_bff_signature("GET", "/fragment", {}, now_unix=now))


if __name__ == "__main__":
    unittest.main()
