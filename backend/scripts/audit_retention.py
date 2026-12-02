"""Manual security audit retention maintenance."""

import argparse
import asyncio

from sqlalchemy.ext.asyncio import (
    create_async_engine,
    async_sessionmaker,
)

from app.config import settings
from app.core.security.audit_retention import (
    apply_audit_retention,
)


async def main():
    parser = argparse.ArgumentParser(
        description="AEGIS-AI audit retention maintenance"
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Explicitly authorize deletion of expired records",
    )

    args = parser.parse_args()

    engine = create_async_engine(settings.database_url)
    factory = async_sessionmaker(engine)

    try:
        result = await apply_audit_retention(
            factory,
            retention_days=settings.audit_retention_days,
            batch_size=settings.audit_retention_batch_size,
            dry_run=not args.apply,
        )

        print("AEGIS-AI Audit Retention")
        print("Cutoff:", result.cutoff.isoformat())
        print("Eligible:", result.eligible)
        print("Deleted:", result.deleted)
        print("Dry run:", result.dry_run)

    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
