# Universal Auth

A highly extensible, hybrid authentication module that acts as a **100% drop-in replacement** for `requests.Session` (and `aiohttp.ClientSession`).

It manages, generates, and **auto-refreshes** cookies for web APIs completely invisibly. You just make standard `.get()` and `.post()` requests, and if a session expires, the library automatically pauses, logs back in behind the scenes, and retries the request without your script ever crashing.

Built to be incredibly easy for beginners, yet powerful enough to drive headless Android Master Token OAuth flows and custom session-gate bypasses.

---

## Features
- **Zero Learning Curve**: `AutoRefreshingSession` inherits directly from `requests.Session`. It returns standard `Response` objects, meaning it works instantly with existing code or third-party SDKs.
- **"Noob-Friendly" 1-Liners**: Built-in helper methods like `ensure_google_oauth()` mean you don't have to write any boilerplate login logic.
- **Google OAuth Engine**: Silently authenticate and traverse "Sign in with Google" redirect loops using existing web cookies or an Android Master Token.
- **Browser Extraction**: Extract cookies natively from your local Chrome, Firefox, Edge, etc.
- **Playwright GUI**: Pop up a visible browser when cookies expire, wait for the user to log in, grab the tokens, and seamlessly resume the script.
- **Auto-Recovery**: If a `401 Unauthorized` hits, it pauses, re-runs the last successful login method, securely restores your custom HTTP headers, and retries the request seamlessly.
- **Centralized Google Cache**: Standardizes Google SSO across all your tools. Apps share a unified `~/.local/share/gaccount/` cache, minimizing suspicious login requests.

---

## Installation

```bash
pip install -e .

# If you want Google OAuth / Master Token support:
pip install -e .[google]
```

---

## Quick Start (The "Noob" Guide)

Here is a complete, bulletproof script. It initializes your auth, handles Google OAuth automatically, wraps it in an auto-recovering session, and hits a protected endpoint.

```python
import os
from universal_auth.core import AuthManager
from universal_auth.client import AutoRefreshingSession

# 1. Initialize Auth State (saves your app cookies to ~/.local/share/my_demo_app/credentials.json)
auth = AuthManager(app_name="my_demo_app")

# 2. Blindly ensure we are logged in. 
# If you already have a working session, this does nothing.
# If you don't, it handles the ENTIRE login and OAuth flow automatically!
auth.ensure_google_oauth(
    email="you@example.com",
    master_token=os.environ.get("GOOGLE_MASTER_TOKEN"), # Optional if you already have cached cookies
    oauth_url="https://api.example.com/auth/google/login"
)

# 3. Create the drop-in Session Replacement
# Persistent headers defined here will survive and be re-injected even during auto-refreshes!
session = AutoRefreshingSession(
    auth_manager=auth,
    base_url="https://api.example.com",
    default_headers={
        "Accept": "application/json",
        "X-Requested-With": "XMLHttpRequest"
    }
)

# 4. Make standard requests! 
# If the session expired between runs, it auto-recovers completely invisibly right here.
response = session.get("/protected/endpoint")

# It's a standard requests.Response object!
print(response.status_code)
print(response.json())
```

---

## Authentication Methods

The `AuthManager` comes with several built-in 1-liners. Use whichever method fits your project:

### 1. Google OAuth (Master Token or Web Cookies)
The most robust headless method. It uses the central `~/.local/share/gaccount/` cache to prevent redundant logins.
```python
auth.ensure_google_oauth(
    email="you@example.com",
    master_token="aas_et/...",   # Provide to generate new cookies if the cache is dead
    google_cookies={"SID": "..."}, # OR provide explicit web cookies to bypass the master token entirely
    oauth_url="https://target.site/oauth/google"
)
```

### 2. Browser Extraction
Extracts cookies from your local web browser. Great for quick and dirty scripts.
```python
if not auth.cookies:
    auth.login_with_browser(domain="github.com", user_agent="Mozilla/5.0...")
```

### 3. Playwright Interactive GUI
Pops up a real browser, waits for the user to solve CAPTCHAs or log in manually, then captures the cookies.
```python
if not auth.cookies:
    auth.login_with_playwright(
        login_url="https://example.com/login",
        target_domain="example.com",
        success_cookie_name="session_id"
    )
```

---

## Advanced Usage

### Async Support (aiohttp)
Perfect for high-performance scraping. `AsyncAutoRefreshingSession` inherits directly from `aiohttp.ClientSession`.

```python
import asyncio
from universal_auth.core import AuthManager
from universal_auth.client import AsyncAutoRefreshingSession

async def main():
    auth = AuthManager(app_name="my-app")
    auth.ensure_google_oauth(...)
    
    async with AsyncAutoRefreshingSession(auth, base_url="https://api.example.com") as session:
        # Transparently auto-recovers on 401s!
        response = await session.get("/user")
        data = await response.json()
        print(data)

asyncio.run(main())
```

### Custom Unauthorized Detection
Some APIs return a `302` redirect to `/login` or a `200 OK` with a JSON error instead of a standard `401` HTTP status. Pass a custom `is_unauthorized` callback to teach the session when to refresh:

```python
def my_custom_unauthorized_check(response):
    if response.status_code == 401:
        return True
    if response.status_code == 302 and "/login" in response.headers.get("Location", ""):
        return True
    return False

session = AutoRefreshingSession(
    auth_manager=auth,
    is_unauthorized=my_custom_unauthorized_check
)
```

### Writing Custom Providers
Need to handle a complex login flow (like intercepting 2FA or clicking specific buttons)? Write a custom provider!

```python
from universal_auth.core import AuthManager, ProviderRegistry
from universal_auth.providers.base import BaseProvider

class MyCustomProvider(BaseProvider):
    PROVIDER_NAME = "my_custom_flow"
    
    def __init__(self, target_url: str):
        self.target_url = target_url
        
    def get_cookies(self, force_refresh=False):
        # Do your complex Selenium/Requests login logic here...
        return {"custom_session": "12345"}

    def to_dict(self):
        return {"name": self.name, "target_url": self.target_url}
        
    @classmethod
    def from_dict(cls, data):
        return cls(target_url=data["target_url"])

# Register your provider
ProviderRegistry.register(MyCustomProvider)

# Use it!
auth = AuthManager("my-app")
auth.login(MyCustomProvider(target_url="https://custom.com/login"))
```
