"""Live authentication verification for AEGIS-AI."""

from getpass import getpass

import httpx


BASE_URL = "http://127.0.0.1:8000"
ORIGIN = BASE_URL


def main():
    password = getpass("Administrator password: ")

    with httpx.Client(
        base_url=BASE_URL,
        timeout=15,
        headers={"Origin": ORIGIN},
    ) as client:

        response = client.get("/auth/me")
        assert response.status_code == 401
        print("1. Unauthenticated access rejected: PASS")

        response = client.post(
            "/auth/login",
            json={
                "username": "admin",
                "password": "deliberately-wrong-password",
            },
        )
        assert response.status_code == 401
        print("2. Invalid credentials rejected: PASS")

        response = client.post(
            "/auth/login",
            json={
                "username": "admin",
                "password": password,
            },
            headers={"Origin": "https://untrusted.example"},
        )
        assert response.status_code == 403
        print("3. Cross-origin login rejected: PASS")

        response = client.post(
            "/auth/login",
            json={
                "username": "admin",
                "password": password,
            },
        )

        assert response.status_code == 200, (
            f"Login failed: HTTP {response.status_code}"
        )
        assert response.json()["user"]["role"] == "admin"
        print("4. Administrator login: PASS")

        assert "aegis_session" in client.cookies
        token = client.cookies.get("aegis_session")
        print("5. Session cookie issued: PASS")

        cookie = response.headers["set-cookie"].lower()

        assert "httponly" in cookie
        assert "samesite=strict" in cookie
        assert "max-age=28800" in cookie
        print("6. Cookie security attributes: PASS")

        assert response.headers.get("cache-control") == "no-store"
        print("7. Authentication response caching disabled: PASS")

        response = client.get("/auth/me")

        assert response.status_code == 200
        assert response.json()["username"] == "admin"
        assert response.json()["role"] == "admin"
        assert "password_hash" not in response.json()
        assert "password" not in response.json()
        print("8. Authenticated identity verified: PASS")

        response = client.post("/auth/logout")
        assert response.status_code == 200
        assert "aegis_session" not in client.cookies
        print("9. Logout and cookie removal: PASS")

        response = client.get("/auth/me")
        assert response.status_code == 401
        print("10. Logged-out access rejected: PASS")

        response = client.get(
            "/auth/me",
            headers={
                "Cookie": f"aegis_session={token}"
            },
        )

        assert response.status_code == 401
        print("11. Revoked token replay rejected: PASS")

    print("\nLive authentication lifecycle: 11/11 PASS")


if __name__ == "__main__":
    main()
