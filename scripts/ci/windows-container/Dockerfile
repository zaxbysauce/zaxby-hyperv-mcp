ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
SHELL ["powershell", "-NoLogo", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"]

# PortableGit (digest-pinned): ships bash.exe, which the drift generator and
# the vendored verifier need. MinGit-busybox has NO bash on PATH, which made
# the drift-inventory child fail with FileNotFoundError (WinError 2).
ARG GIT_URL=https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/PortableGit-2.56.1.2-64-bit.7z.exe
ARG GIT_SHA256=61c3b2828a05e801c8b0f70abfd6df3d8af8c25dfd117d96aadb28f6f326f391
ARG SEVENZIPR_URL=https://github.com/ip7z/7zip/releases/download/26.01/7zr.exe
ARG SEVENZIPR_SHA256=abcf64ae1cbafddb5395e4cdd3bdc7e3e0561d54a0c6380e3dd43bdbffe519a2
RUN New-Item -ItemType Directory -Force C:\\Tools | Out-Null; \
    Invoke-WebRequest -UseBasicParsing $env:SEVENZIPR_URL -OutFile C:\\Tools\\7zr.exe; \
    if ((Get-FileHash C:\\Tools\\7zr.exe -Algorithm SHA256).Hash.ToLowerInvariant() -ne $env:SEVENZIPR_SHA256) { throw '7-Zip digest mismatch' }; \
    Invoke-WebRequest -Uri $env:GIT_URL -OutFile C:\\Tools\\git.7z.exe; \
    if ((Get-FileHash -Algorithm SHA256 C:\\Tools\\git.7z.exe).Hash.ToLowerInvariant() -ne $env:GIT_SHA256) { throw 'Portable Git digest mismatch' }; \
    C:\\Tools\\7zr.exe x C:\\Tools\\git.7z.exe -oC:\\Tools\\Git -y -bd -bb0; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    Remove-Item -LiteralPath C:\\Tools\\git.7z.exe,C:\\Tools\\7zr.exe -Force; \
    C:\\Tools\\Git\\bin\\bash.exe --version; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

WORKDIR C:/src
COPY . .
RUN icacls C:\\src /grant '*S-1-5-93-2-2:(OI)(CI)M' | Out-Null; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python -m venv C:\\venv; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

ARG PILLOW_VERSION=""
ENV PYTHONDONTWRITEBYTECODE=1
RUN $containerPath = 'C:\\venv\\Scripts;C:\\Tools\\Git\\cmd;C:\\Tools\\Git\\bin;C:\\Tools\\Git\\usr\\bin;' + $env:PATH; setx /M PATH $containerPath | Out-Null; \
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
