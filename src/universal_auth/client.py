import logging
import requests
from typing import Callable, Optional
from universal_auth.core import AuthManager, AuthError

logger = logging.getLogger(__name__)

class AutoRefreshingSession(requests.Session):
    """
    An HTTP session that automatically attempts to refresh auth on 401 Unauthorized.
    Inherits directly from requests.Session, making it a 100% drop-in replacement.
    
    Args:
        auth_manager: The AuthManager instance to use for session management.
        base_url: Optional base URL to prepend to relative paths.
        is_unauthorized: Optional callable that receives the response and returns
            True if the session is expired. Defaults to checking for a 401 status.
    """
    def __init__(
        self,
        auth_manager: AuthManager,
        base_url: str = "",
        is_unauthorized: Optional[Callable[[requests.Response], bool]] = None,
    ):
        super().__init__()
        self.auth_manager = auth_manager
        self.base_url = base_url.rstrip("/")
        self.is_unauthorized = is_unauthorized or (lambda r: r.status_code == 401)
        
        # Initialize session state from auth manager
        if self.auth_manager.user_agent:
            self.headers.update({"User-Agent": self.auth_manager.user_agent})
        self.cookies.update(self.auth_manager.cookies)

    def request(self, method, url, *args, **kwargs):
        raise_for_status = kwargs.pop("raise_for_status", True)
        
        # Prepend base_url if path is relative
        if self.base_url and not url.startswith("http"):
            url = f"{self.base_url}/{url.lstrip('/')}"
            
        # Perform original request
        response = super().request(method, url, *args, **kwargs)
        
        # Auto-recovery logic
        if self.is_unauthorized(response):
            logger.warning("Received unauthorized response. Triggering auth refresh...")
            try:
                self.auth_manager.refresh()
                # Update this session's state with the fresh cookies and UA
                if self.auth_manager.user_agent:
                    self.headers.update({"User-Agent": self.auth_manager.user_agent})
                self.cookies.clear()
                self.cookies.update(self.auth_manager.cookies)
                
                # Retry the exact same request
                response = super().request(method, url, *args, **kwargs)
            except AuthError as e:
                logger.error(f"Failed to auto-recover session: {e}")
                
        if raise_for_status:
            response.raise_for_status()
            
        return response

try:
    import aiohttp
except ImportError:
    aiohttp = None

if aiohttp:
    class AsyncAutoRefreshingSession(aiohttp.ClientSession):
        """
        Async HTTP session that automatically attempts to refresh auth on 401 Unauthorized.
        Inherits directly from aiohttp.ClientSession.
        """
        def __init__(
            self,
            auth_manager: AuthManager,
            base_url: str = "",
            is_unauthorized: Optional[Callable] = None,
            **kwargs
        ):
            self.auth_manager = auth_manager
            self.is_unauthorized = is_unauthorized or (lambda r: r.status == 401)
            
            # Initialize session state
            headers = kwargs.pop("headers", {})
            if self.auth_manager.user_agent:
                headers["User-Agent"] = self.auth_manager.user_agent
            kwargs["headers"] = headers
            
            if base_url:
                kwargs["base_url"] = base_url.rstrip("/")
                
            super().__init__(cookies=self.auth_manager.cookies, **kwargs)

        async def _request(self, method, str_or_url, *args, **kwargs):
            raise_for_status = kwargs.pop("raise_for_status", True)
            response = await super()._request(method, str_or_url, *args, **kwargs)
            
            if self.is_unauthorized(response):
                logger.warning("Async: Received unauthorized response. Triggering synchronous auth refresh...")
                try:
                    self.auth_manager.refresh()
                    
                    # Update internal cookie jar
                    self.cookie_jar.clear()
                    self.cookie_jar.update_cookies(self.auth_manager.cookies)
                    
                    # Consume/release the previous response to prevent connection leaks
                    await response.release()
                    
                    # Retry the request
                    response = await super()._request(method, str_or_url, *args, **kwargs)
                except AuthError as e:
                    logger.error(f"Failed to auto-recover async session: {e}")

            if raise_for_status:
                response.raise_for_status()

            return response

