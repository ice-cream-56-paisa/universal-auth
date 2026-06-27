from typing import Dict, Any, Optional

class BaseProvider:
    """Base class for all authentication providers."""
    
    PROVIDER_NAME: str = "base"
    
    @property
    def name(self) -> str:
        return self.PROVIDER_NAME
        
    def get_cookies(self, force_refresh: bool = False) -> Dict[str, str]:
        """Fetch and return cookies as a dictionary. 
        If force_refresh is True, the provider should bypass any internal caching."""
        raise NotImplementedError()
        
    def get_user_agent(self) -> Optional[str]:
        """Return the User-Agent associated with these cookies, if any."""
        return None
        
    def to_dict(self) -> Dict[str, Any]:
        """Serialize provider config for future headless recovery."""
        return {"name": self.name}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'BaseProvider':
        """Reconstruct the provider from a serialized dictionary."""
        raise NotImplementedError("Providers must implement from_dict for auto-recovery")

