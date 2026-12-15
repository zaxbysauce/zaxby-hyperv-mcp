ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
SHELL ["powershell", "-NoLogo", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"]

ARG MINGIT_URL=https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/MinGit-2.56.1-busybox-64-bit.zip
ARG MINGIT_SHA256=baa40c1b8d5897826f47c2b819156553b89833bc52cb42cdfca7d1f0faeed34a
RUN Invoke-WebRequest -Uri $env:MINGIT_URL -OutFile C:\\Windows\\Temp\\mingit.zip; \
    if ((Get-FileHash -Algorithm SHA256 C:\\Windows\\Temp\\mingit.zip).Hash.ToLowerInvariant() -ne $env:MINGIT_SHA256.ToLowerInvariant()) { throw 'MinGit digest mismatch' }; \
    New-Item -ItemType Directory -Force C:\\Tools\\MinGit | Out-Null; \
    Expand-Archive -LiteralPath C:\\Windows\\Temp\\mingit.zip -DestinationPath C:\\Tools\\MinGit; \
    Remove-Item -LiteralPath C:\\Windows\\Temp\\mingit.zip -Force

WORKDIR C:/src
COPY . .
RUN icacls C:\\src /grant '*S-1-5-93-2-2:(OI)(CI)M' | Out-Null; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python -m venv C:\\venv; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

ARG PILLOW_VERSION=""
ENV PYTHONDONTWRITEBYTECODE=1
RUN $containerPath = 'C:\\venv\\Scripts;C:\\Tools\\MinGit\\cmd;C:\\Tools\\MinGit\\bin;C:\\Tools\\MinGit\\usr\\bin;' + $env:PATH; setx /M PATH $containerPath | Out-Null; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
RUN C:\\venv\\Scripts\\python.exe -m pip install --no-cache-dir --upgrade pip; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    if ($env:PILLOW_VERSION) { C:\\venv\\Scripts\\python.exe -m pip install "pillow==$env:PILLOW_VERSION" }; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    C:\\venv\\Scripts\\python.exe -m pip install -e '.[dev]'; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    icacls C:\\venv /grant '*S-1-5-93-2-2:(OI)(CI)M' /T /C | Out-Null; \
    $b = 'aW1wb3J0IHN5cywgc3lzY29uZmlnLCBvcywgc3VicHJvY2VzcwpwcmludCgnZXhlJywgc3lzLmV4ZWN1dGFibGUpCnByaW50KCdwcmVmaXgnLCBzeXMucHJlZml4KQpwcmludCgnYmFzZScsIHN5cy5iYXNlX3ByZWZpeCkKY2ZnID0gb3MucGF0aC5qb2luKHN5cy5wcmVmaXgsICdweXZlbnYuY2ZnJykKcHJpbnQoJ3B5dmVudicsIG9wZW4oY2ZnKS5yZWFkKCkuc3RyaXAoKS5yZXBsYWNlKCdcbicsICcgfCAnKSBpZiBvcy5wYXRoLmV4aXN0cyhjZmcpIGVsc2UgJ0FCU0VOVCcpCnByaW50KCdwbGF0bGliJywgc3lzY29uZmlnLmdldF9wYXRocygpWydwbGF0bGliJ10pCnByaW50KCdzeXNwYXRoJywgc3lzLnBhdGgpCnNwID0gc3lzY29uZmlnLmdldF9wYXRocygpWydwbGF0bGliJ10KdHJ5OgogICAgbmFtZXMgPSBzb3J0ZWQob3MubGlzdGRpcihzcCkpWzoxNF0KICAgIHByaW50KCdzaXRlLXBhY2thZ2VzIGhlYWQ6JywgbmFtZXMpCmV4Y2VwdCBFeGNlcHRpb24gYXMgZToKICAgIHByaW50KCdsaXN0ZGlyIGZhaWxlZDonLCB0eXBlKGUpLl9fbmFtZV9fLCBlKQppbXBvcnQgaW1wb3J0bGliLnV0aWwKc3BlYyA9IGltcG9ydGxpYi51dGlsLmZpbmRfc3BlYygnUElMJykKcHJpbnQoJ1BJTCBzcGVjOicsIHNwZWMpCmlmIHNwZWMgaXMgbm90IE5vbmU6CiAgICBwcmludCgnUElMIG9yaWdpbjonLCBzcGVjLm9yaWdpbiwgJ3N1Ym1vZHVsZV9zZWFyY2hfbG9jYXRpb25zOicsIGxpc3Qoc3BlYy5zdWJtb2R1bGVfc2VhcmNoX2xvY2F0aW9ucyBvciBbXSkpCiAgICBpbml0ID0gc3BlYy5vcmlnaW4KICAgIHByaW50KCdpbml0IGV4aXN0czonLCBvcy5wYXRoLmV4aXN0cyhpbml0KSBpZiBpbml0IGVsc2UgTm9uZSkKICAgIHRyeToKICAgICAgICBpbXBvcnQgUElMCiAgICAgICAgcHJpbnQoJ1BJTCBpbXBvcnQgT0snLCBQSUwuX192ZXJzaW9uX18pCiAgICBleGNlcHQgRXhjZXB0aW9uIGFzIGU6CiAgICAgICAgcHJpbnQoJ1BJTCBpbXBvcnQgZmFpbGVkOicsIHR5cGUoZSkuX19uYW1lX18sIGUpCnIgPSBzdWJwcm9jZXNzLnJ1bihbc3lzLmV4ZWN1dGFibGUsICctbScsICdwaXAnLCAnc2hvdycsICdQaWxsb3cnXSwgY2FwdHVyZV9vdXRwdXQ9VHJ1ZSwgdGV4dD1UcnVlKQpwcmludCgncGlwLXNob3ctcmMnLCByLnJldHVybmNvZGUpCnByaW50KHIuc3Rkb3V0LnN0cmlwKClbOjMwMF0pCg=='; [IO.File]::WriteAllText('C:\\probe.py', [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($b))); \
    C:\\venv\\Scripts\\python.exe C:\\probe.py; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }


USER ContainerUser
CMD ["C:\\venv\\Scripts\\python.exe", "C:\\probe.py"]
