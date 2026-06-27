import logging
import requests
import json
import os
import uuid
from pathlib import Path
from typing import Callable, Dict, Any, Optional

from universal_auth.providers.base import BaseProvider
from universal_auth.core import AuthError

logger = logging.getLogger(__name__)

# UA used only for the Google OAuth session (hitting accounts.google.com).
# Google needs this to look like a real browser; the Android Chrome UA works fine.
_GOOGLE_UA = "Mozilla/5.0 (Linux; Android 9; Build/PI) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"


class GoogleOAuthProvider(BaseProvider):
    """
    Authenticates using Google Web Cookies to drive an OAuth flow on a target site.

    Flow:
      1. Load cached Google cookies from config_dir/{email}_cookies.json
      2. If missing/expired and master_token is set, regenerate via gpsoauth
      3. GET oauth_url with the Google session, follow redirects to land on the
         target site with fresh cookies
      4. Optionally call post_oauth_hook(session, final_response) for any
         site-specific handling (e.g. session-limit gates)

    master_token and android_id are stored separately in
    config_dir/{email}.json (the "gaccount" dir) so they survive across
    re-logins without appearing in every app's credentials file.

    UA split:
      _google_ua  — used only for the Google OAuth session; never saved to
                    the app credentials file.
      _app_ua     — saved to credentials and used for all subsequent app API
                    calls (e.g. "ScalerCLI"). This is what the site sees on
                    every request and what session-management comparisons use.
    """

    PROVIDER_NAME = "google_oauth"

    def __init__(
        self,
        email: str,
        master_token: Optional[str] = None,
        android_id: Optional[str] = None,
        config_dir: Optional[str] = None,
        oauth_url: Optional[str] = None,
        google_cookies: Optional[Dict[str, str]] = None,
        app_user_agent: Optional[str] = None,
        post_oauth_hook: Optional[Callable[[requests.Session, requests.Response], None]] = None,
    ):
        self.email = email
        self.master_token = master_token
        self.android_id = android_id or uuid.uuid4().hex[:16]
        self.oauth_url = oauth_url
        self.google_cookies = google_cookies
        # UA saved to credentials and sent on every app API request.
        self._app_ua = app_user_agent or ""
        # UA for the Google OAuth session (accounts.google.com).
        # We must use the exact same UA as the app to prevent target sites
        # from invalidating the session immediately due to a User-Agent mismatch.
        self._google_ua = self._app_ua or _GOOGLE_UA
        self.post_oauth_hook = post_oauth_hook

        self.config_dir = Path(config_dir) if config_dir else Path.home() / ".local" / "share" / "gaccount"

    def get_user_agent(self) -> Optional[str]:
        # Returns the app UA — this is what AuthManager saves to credentials.json
        # and what AutoRefreshingSession sets on all subsequent requests.
        return self._app_ua or None

    # ------------------------------------------------------------------
    # Google session (with cookie cache + gpsoauth fallback)
    # ------------------------------------------------------------------

    def _get_google_session(self, force_refresh: bool = False) -> requests.Session:
        session = requests.Session()
        session.headers.update({"User-Agent": self._google_ua})

        # 1. Explicit cookies passed in
        if not force_refresh and self.google_cookies:
            session.cookies.update(self.google_cookies)
            if "SID" in self.google_cookies or "__Secure-1PSID" in self.google_cookies:
                return session

        # 2. Cached cookies on disk
        self.config_dir.mkdir(parents=True, exist_ok=True)
        cookie_file = self.config_dir / f"{self.email}_cookies.json"

        if not force_refresh and cookie_file.exists():
            try:
                cookies = json.loads(cookie_file.read_text())
                if "SID" in cookies or "__Secure-1PSID" in cookies:
                    session.cookies.update(cookies)
                    return session
            except Exception:
                pass

        # 3. Regenerate via master token
        if not self.master_token:
            raise AuthError(
                f"No valid Google cookies for {self.email} and no master_token to regenerate them."
            )

        try:
            import gpsoauth
        except ImportError:
            raise AuthError("gpsoauth is required: pip install gpsoauth")

        result = gpsoauth.perform_oauth(
            email=self.email,
            master_token=self.master_token,
            android_id=self.android_id,
            service="weblogin:continue=https://accounts.google.com/",
            app="com.google.android.gsf.login",
            client_sig="38918a453d07199354f8b19af05ec6562ced5788",
        )

        merge_url = result.get("Auth")
        if not merge_url:
            raise AuthError(
                f"Master Token is expired or revoked. Google responded: {result}"
            )

        session.get(merge_url, allow_redirects=True)

        # Cache atomically
        tmp = cookie_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(session.cookies.get_dict(), indent=2))
        os.replace(tmp, cookie_file)

        return session

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def get_cookies(self, force_refresh: bool = False) -> Dict[str, str]:
        session = self._get_google_session(force_refresh=force_refresh)

        if self.oauth_url:
            logger.info(f"Executing Google OAuth flow to: {self.oauth_url}")
            resp = session.get(self.oauth_url, allow_redirects=True)

            # Google cookies expired — regenerate and retry
            if "accounts.google.com" in resp.url and "signin" in resp.url.lower():
                logger.info("Google session expired; regenerating from master token...")
                session = self._get_google_session(force_refresh=True)
                resp = session.get(self.oauth_url, allow_redirects=True)

            # Site-specific post-login handling (injected by caller)
            if self.post_oauth_hook:
                try:
                    self.post_oauth_hook(session, resp)
                except Exception as exc:
                    logger.warning(f"post_oauth_hook raised: {exc}")

        # Persist master_token + android_id to gaccount dir
        self._save_gaccount_credentials()

        # Return only cookies for the target site's domain, not Google's.
        # session.cookies accumulates cookies from the entire redirect chain
        # (including accounts.google.com), so we must filter by domain.
        if self.oauth_url:
            from urllib.parse import urlsplit
            target_host = urlsplit(self.oauth_url).hostname or ""
            # Keep cookies whose domain is the target host or a subdomain of it.
            # e.g. oauth_url = "https://www.scaler.com/..." → keep *.scaler.com
            # Strip leading "www." to match bare domain + subdomains.
            bare_domain = target_host.lstrip("www.") if target_host.startswith("www.") else target_host
            site_cookies = {
                c.name: c.value
                for c in session.cookies
                if c.domain and (
                    c.domain == bare_domain
                    or c.domain.endswith("." + bare_domain)
                    or c.domain == target_host
                )
            }
            if site_cookies:
                return site_cookies
            # Fallback: if domain matching yielded nothing (unusual), return all
            logger.warning(
                "Domain-filtered cookies were empty for %s; returning full jar", bare_domain
            )

        return session.cookies.get_dict()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _save_gaccount_credentials(self) -> None:
        """Persist master_token + android_id to gaccount dir for future regeneration."""
        if not self.master_token:
            return
        self.config_dir.mkdir(parents=True, exist_ok=True)
        cred_file = self.config_dir / f"{self.email}.json"
        data: dict = {}
        if cred_file.exists():
            try:
                data = json.loads(cred_file.read_text())
            except Exception:
                pass
        data.update({"email": self.email, "master_token": self.master_token, "android_id": self.android_id})
        tmp = cred_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        os.replace(tmp, cred_file)

    def to_dict(self) -> Dict[str, Any]:
        """
        Serialize for storage in the app credentials file.
        master_token and android_id are NOT included — they live in the
        gaccount dir (config_dir/{email}.json) and are loaded from there
        automatically by from_dict().
        """
        return {
            "name": self.name,
            "email": self.email,
            "config_dir": str(self.config_dir),
            "oauth_url": self.oauth_url,
            "app_user_agent": self._app_ua,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GoogleOAuthProvider":
        email = data["email"]
        config_dir = data.get("config_dir") or str(Path.home() / ".local" / "share" / "gaccount")

        # Load master_token/android_id from gaccount dir (not from app credentials)
        master_token = None
        android_id = None
        gaccount_file = Path(config_dir) / f"{email}.json"
        if gaccount_file.exists():
            try:
                gd = json.loads(gaccount_file.read_text())
                master_token = gd.get("master_token")
                android_id = gd.get("android_id")
            except Exception:
                pass

        return cls(
            email=email,
            master_token=master_token,
            android_id=android_id,
            config_dir=config_dir,
            oauth_url=data.get("oauth_url"),
            app_user_agent=data.get("app_user_agent"),
        )
