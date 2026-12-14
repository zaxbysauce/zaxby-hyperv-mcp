ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
SHELL ["powershell", "-NoLogo", "-NoProfile", "-Command", "$ErrorActionPreference='Stop';"]
WORKDIR C:/src
COPY . .
ARG PILLOW_VERSION=""
ENV PYTHONDONTWRITEBYTECODE=1
RUN python -m pip install --upgrade pip; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python -m pip install -e '.[dev]'; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    if ($env:PILLOW_VERSION) { python -m pip install \"pillow==$env:PILLOW_VERSION\" }; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
USER ContainerUser
