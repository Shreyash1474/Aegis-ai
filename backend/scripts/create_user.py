"""Interactive account provisioning utility."""

import argparse
import asyncio
from getpass import getpass

from sqlalchemy.ext.asyncio import (
    async_sessionmaker,
    create_async_engine,
)

from app.config import settings
from app.core.security.accounts import create_user


async def provision(username, password, role):
    engine = create_async_engine(settings.database_url)

    try:
        factory = async_sessionmaker(
            engine,
            expire_on_commit=False,
        )

        async with factory() as session:
            user = await create_user(
                session, username, password, role
            )

            await session.commit()

            print("Account created successfully.")
            print(f"Username: {user.username}")
            print(f"Role: {user.role}")
            print(f"Active: {user.is_active}")

    finally:
        await engine.dispose()


def main():
    parser = argparse.ArgumentParser(
        description="AEGIS-AI account provisioning"
    )

    parser.add_argument("--username", required=True)

    parser.add_argument(
        "--role",
        choices=["admin", "analyst", "demo"],
        default="analyst",
    )

    args = parser.parse_args()

    password = getpass("Password: ")
    confirmation = getpass("Confirm password: ")

    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    try:
        asyncio.run(
            provision(args.username, password, args.role)
        )
    except ValueError as exc:
        raise SystemExit(str(exc))


if __name__ == "__main__":
    main()
