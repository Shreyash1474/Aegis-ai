FROM aegis-backend-base:local

RUN uv pip install --system greenlet==3.3.1

RUN python -c "import greenlet; import sqlalchemy.ext.asyncio; print('Dependency verification successful')"
