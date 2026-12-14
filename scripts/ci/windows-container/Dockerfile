ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
SHELL ["powershell", "-NoLogo", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"]

ARG MINGIT_URL=https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-busybox-64-bit.zip
ARG MINGIT_SHA256=baa40c1b8d5897826f47c2b819156553b89833bc52cb42cdfca7d1f0faeed34a
RUN Invoke-WebRequest -Uri $env:MINGIT_URL -OutFile C:\Windows\Temp\mingit.zip; \
    if ((Get-FileHash -Algorithm SHA256 C:\Windows\Temp\mingit.zip).Hash.ToLowerInvariant() -ne $env:MINGIT_SHA256.ToLowerInvariant()) { throw 'MinGit digest mismatch' }; \
    New-Item -ItemType Directory -Force C:\Tools\MinGit | Out-Null; \
    Expand-Archive -LiteralPath C:\Windows\Temp\mingit.zip -DestinationPath C:\Tools\MinGit; \
    Remove-Item -LiteralPath C:\Windows\Temp\mingit.zip -Force

WORKDIR C:/src
COPY . .
RUN icacls C:\src /grant 'ContainerUser:(OI)(CI)M' | Out-Null; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python -m venv C:\venv; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

ARG PILLOW_VERSION=""
ENV PYTHONDONTWRITEBYTECODE=1 \
    PATH="C:\venv\Scripts;C:\Tools\MinGit\cmd;C:\Tools\MinGit\bin;C:\Tools\MinGit\usr\bin;${PATH}"
RUN C:\venv\Scripts\python.exe -m pip install --upgrade pip; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    C:\venv\Scripts\python.exe -m pip install -e '.[dev]'; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    if ($env:PILLOW_VERSION) { C:\venv\Scripts\python.exe -m pip install \"pillow==$env:PILLOW_VERSION\" }; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

USER ContainerUser
RUN git --version; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python --version; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python -c "import shutil; assert shutil.which('hyperv-mcp-http'), 'controller entry point missing'"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
