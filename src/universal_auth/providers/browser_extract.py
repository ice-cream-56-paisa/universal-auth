import logging
from typing import Dict, Any, Optional
from universal_auth.providers.base import BaseProvider

logger = logging.getLogger(__name__)

class BrowserExtractProvider(BaseProvider):
    """Extracts existing cookies from the user's local web browser."""
    
    PROVIDER_NAME = "browser_extract"
    
    def __init__(self, domain: str, browser: Optional[str] = None):
        self.domain = domain
        self.browser = browser

    def get_cookies(self, force_refresh: bool = False) -> Dict[str, str]:
        import browser_cookie3 as bc
        import sys
        
        # Monkeypatch fixes for Linux (Arc/Firefox)
        _orig_expand_paths = getattr(bc, "_expand_paths", None)
        if _orig_expand_paths:
            def _patched_expand_paths(paths, os_name):
                if paths is None: return None
                return _orig_expand_paths(paths, os_name)
            bc._expand_paths = _patched_expand_paths

        # Monkeypatch: support Firefox on Android/Termux
        if sys.platform.startswith('linux'):
            android_firefox_path = '/data/data/org.mozilla.firefox/files/mozilla'
            
            # Use bc.FirefoxBased if available
            FirefoxBased = getattr(bc, 'FirefoxBased', None)
            if FirefoxBased:
                original_firefoxbased_init = FirefoxBased.__init__
                
                def patched_firefoxbased_init(self, browser_name, cookie_file=None, domain_name="", key_file=None, **kwargs):
                    if browser_name == 'Firefox' and 'linux_data_dirs' in kwargs:
                        if android_firefox_path not in kwargs['linux_data_dirs']:
                            kwargs['linux_data_dirs'].insert(0, android_firefox_path)
                    return original_firefoxbased_init(self, browser_name, cookie_file, domain_name, key_file, **kwargs)
                
                FirefoxBased.__init__ = patched_firefoxbased_init

        BROWSER_MAP = {
            "chrome": bc.Chrome, "firefox": bc.Firefox, "edge": bc.Edge,
            "brave": bc.Brave, "opera": bc.Opera, "safari": bc.Safari, "arc": bc.Arc
        }

        targets = []
        if self.browser:
            if self.browser.lower() in BROWSER_MAP:
                targets.append((self.browser.lower(), BROWSER_MAP[self.browser.lower()]))
            else:
                raise ValueError(f"Browser {self.browser} not supported.")
        else:
            targets = list(BROWSER_MAP.items())

        cookie_dict = {}
        for name, cls in targets:
            try:
                try:
                    obj = cls(domain_name=self.domain)
                except Exception:
                    obj = cls()
                
                cj = obj.load()
                for c in cj:
                    if self.domain in c.domain:
                        cookie_dict[c.name] = c.value
                
                if cookie_dict:
                    logger.info(f"Extracted cookies from {name} for {self.domain}")
                    return cookie_dict
            except Exception as e:
                logger.debug(f"{name} extraction failed: {e}")

        raise RuntimeError(f"Could not extract cookies for {self.domain} from any browser.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "browser": self.browser
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'BrowserExtractProvider':
        return cls(
            domain=data["domain"],
            browser=data.get("browser")
        )
