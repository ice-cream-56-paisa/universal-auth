import logging
from typing import Dict, Any, Optional
from universal_auth.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class PlaywrightGUIProvider(BaseProvider):
    """Opens a visible browser for manual login, waits for a specific cookie/state."""
    
    PROVIDER_NAME = "playwright_gui"
    
    def __init__(self, login_url: str, target_domain: str, success_cookie_name: str, timeout_ms: int = 300000):
        self.login_url = login_url
        self.target_domain = target_domain
        self.success_cookie_name = success_cookie_name
        self.timeout_ms = timeout_ms
        self._ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        )

    def get_user_agent(self) -> Optional[str]:
        return self._ua

    def get_cookies(self, force_refresh: bool = False) -> Dict[str, str]:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise RuntimeError("Playwright is not installed. Run: pip install playwright && playwright install")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False)
            context = browser.new_context(user_agent=self._ua)
            page = context.new_page()

            print(f"Opening {self.login_url} in an interactive browser...")
            page.goto(self.login_url)

            print(f"Please log in. Waiting for cookie '{self.success_cookie_name}'...")
            
            try:
                page.wait_for_function(
                    f"() => document.cookie.includes('{self.success_cookie_name}=')",
                    timeout=self.timeout_ms
                )
            except Exception as e:
                try:
                    browser.close()
                except Exception:
                    pass # Ignore close errors to preserve the original exception
                raise RuntimeError(f"Timeout or error waiting for login: {e}")

            cookies = context.cookies(self.target_domain)
            cookie_dict = {c['name']: c['value'] for c in cookies}
            
            browser.close()
            return cookie_dict

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "login_url": self.login_url,
            "target_domain": self.target_domain,
            "success_cookie_name": self.success_cookie_name,
            "timeout_ms": self.timeout_ms
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'PlaywrightGUIProvider':
        return cls(
            login_url=data["login_url"],
            target_domain=data["target_domain"],
            success_cookie_name=data["success_cookie_name"],
            timeout_ms=data.get("timeout_ms", 300000)
        )
