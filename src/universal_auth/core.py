import json
import logging
import os
from pathlib import Path
from typing import Dict, Any, Optional, Type
import requests

from universal_auth.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class AuthError(Exception):
    pass

class ProviderRegistry:
    """Registry to map provider names to their classes."""
    _providers: Dict[str, Type[BaseProvider]] = {}

    @classmethod
    def register(cls, provider_cls: Type[BaseProvider]):
        cls._providers[provider_cls.PROVIDER_NAME] = provider_cls

    @classmethod
    def get(cls, name: str) -> Type[BaseProvider]:
        return cls._providers.get(name)

# Pre-register built-in providers
from universal_auth.providers.browser_extract import BrowserExtractProvider
from universal_auth.providers.playwright_gui import PlaywrightGUIProvider
from universal_auth.providers.google_oauth import GoogleOAuthProvider

ProviderRegistry.register(BrowserExtractProvider)
ProviderRegistry.register(PlaywrightGUIProvider)
ProviderRegistry.register(GoogleOAuthProvider)

class AuthManager:
    """
    Manages session state, handles saving/loading cookies,
    and acts as a factory to recover sessions using the last known provider.
    """
    def __init__(self, app_name: str, credentials_file: Optional[Path] = None):
        self.app_name = app_name
        if credentials_file:
            self.credentials_file = Path(credentials_file)
            self.config_dir = self.credentials_file.parent
        else:
            self.config_dir = Path.home() / ".local" / "share" / app_name
            self.credentials_file = self.config_dir / "credentials.json"
        self.cookies: Dict[str, str] = {}
        self.user_agent: str = ""
        self.provider_config: Dict[str, Any] = {}
        # Callable hooks applied to provider instances after reconstruction.
        # Keys are provider names, values are callables: hook(provider) -> None
        self._provider_post_init_hooks: Dict[str, Any] = {}
        
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.load()

    def load(self):
        """Load session state from disk."""
        if self.credentials_file.exists():
            try:
                with open(self.credentials_file, 'r') as f:
                    data = json.load(f)

                    self.cookies = data.get("cookies", {})
                    self.user_agent = data.get("user_agent", "")
                    self.provider_config = data.get("provider_config", {})
            except Exception as e:
                logger.warning(f"Failed to load credentials: {e}")

    def save(self):
        """Save session state to disk atomically."""
        data = {
            "cookies": self.cookies,
            "user_agent": self.user_agent,
            "provider_config": self.provider_config
        }
        
        temp_file = self.credentials_file.with_suffix('.tmp')
        with open(temp_file, 'w') as f:
            json.dump(data, f, indent=2)
            
        os.replace(temp_file, self.credentials_file)

    def login(self, provider: BaseProvider, force_refresh: bool = False):
        """Perform a fresh login using the given provider."""
        logger.info(f"Logging in using provider: {provider.name}")
        self.cookies = provider.get_cookies(force_refresh=force_refresh)
        if provider.get_user_agent():
            self.user_agent = provider.get_user_agent()
        self.provider_config = provider.to_dict()
        self.save()

    def _reconstruct_provider(self) -> BaseProvider:
        """Dynamically recreate the provider from saved config."""
        name = self.provider_config.get("name")
        if not name:
            raise AuthError("No provider configuration saved. Cannot refresh.")

        provider_cls = ProviderRegistry.get(name)
        if not provider_cls:
            raise AuthError(f"Unknown or unregistered provider name: {name}")

        provider = provider_cls.from_dict(self.provider_config)

        # Apply any registered post-init hooks (e.g. to restore callables that
        # can't be serialized, like post_oauth_hook on GoogleOAuthProvider)
        hook = self._provider_post_init_hooks.get(name)
        if hook:
            try:
                hook(provider)
            except Exception as e:
                logger.warning(f"provider_post_init_hook for '{name}' raised: {e}")

        return provider

    def refresh(self):
        """Attempt to recover the session automatically."""
        logger.info("Session expired. Attempting to recover...")
        provider = self._reconstruct_provider()
        self.login(provider, force_refresh=True)

    def reload(self):
        """Re-read credentials from disk without triggering a provider login."""
        self.load()

    def get_requests_session(self) -> requests.Session:
        """Returns a configured requests.Session"""
        if not self.cookies:
            raise AuthError("No cookies loaded. Please login first.")
            
        session = requests.Session()
        session.headers.update({"User-Agent": self.user_agent})
        for k, v in self.cookies.items():
            session.cookies.set(k, v)
        return session

    # ---------------------------------------------------------
    # Convenience / Factory Methods for Built-in Providers
    # ---------------------------------------------------------

    def login_with_browser(self, domain: str, user_agent: Optional[str] = None):
        """Extract cookies directly from the local browser."""
        provider = BrowserExtractProvider(domain=domain)
        self.login(provider)
        if user_agent:
            self.user_agent = user_agent
            self.save()

    def login_with_playwright(self, login_url: str, target_domain: str, success_cookie_name: str, timeout_ms: int = 300000):
        """Launch an interactive Playwright browser for the user to log in manually."""
        provider = PlaywrightGUIProvider(
            login_url=login_url,
            target_domain=target_domain,
            success_cookie_name=success_cookie_name,
            timeout_ms=timeout_ms,
        )
        self.login(provider)

    def login_with_google_oauth(
        self, 
        email: str, 
        master_token: Optional[str] = None, 
        android_id: Optional[str] = None, 
        oauth_url: Optional[str] = None,
        google_cookies: Optional[Dict[str, str]] = None,
        app_user_agent: Optional[str] = None
    ):
        """
        Perform a headless Google OAuth flow.
        Can generate cookies from a Master Token or use existing Google cookies directly.
        """
        provider = GoogleOAuthProvider(
            email=email,
            master_token=master_token,
            android_id=android_id,
            oauth_url=oauth_url,
            google_cookies=google_cookies,
            app_user_agent=app_user_agent
        )
        self.login(provider)

    def ensure_google_oauth(
        self, 
        email: str, 
        master_token: Optional[str] = None, 
        android_id: Optional[str] = None, 
        oauth_url: Optional[str] = None,
        google_cookies: Optional[Dict[str, str]] = None,
        app_user_agent: Optional[str] = None
    ):
        """
        Convenience method: Ensures a session exists. 
        If not logged in, performs the Google OAuth flow automatically.
        If already logged in, does nothing (AutoRefreshingClient will fix it if it's expired).
        """
        if not self.cookies:
            self.login_with_google_oauth(email, master_token, android_id, oauth_url, google_cookies, app_user_agent)
