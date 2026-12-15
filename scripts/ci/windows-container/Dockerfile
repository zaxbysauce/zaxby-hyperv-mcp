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
RUN icacls C:\src /grant '*S-1-5-93-2-2:(OI)(CI)M' | Out-Null; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    python -m venv C:\venv; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

ARG PILLOW_VERSION=""
ENV PYTHONDONTWRITEBYTECODE=1
RUN $containerPath = 'C:\venv\Scripts;C:\Tools\MinGit\cmd;C:\Tools\MinGit\bin;C:\Tools\MinGit\usr\bin;' + $env:PATH; setx /M PATH $containerPath | Out-Null; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
RUN C:\venv\Scripts\python.exe -m pip install --no-cache-dir --upgrade pip; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    C:\venv\Scripts\python.exe -m pip install -e '.[dev]'; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    if ($env:PILLOW_VERSION) { C:\venv\Scripts\python.exe -m pip install "pillow==$env:PILLOW_VERSION" }; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    icacls C:\venv /grant '*S-1-5-93-2-2:(OI)(CI)M' /T /C | Out-Null; \
    C:\venv\Scripts\python.exe -c 'import sys,sysconfig,os; print("exe",sys.executable); print("prefix",sys.prefix); print("base",sys.base_prefix); print("config",open(os.path.join(sys.prefix,"pyvenv.cfg")).read().strip()); print("platlib",sysconfig.get_paths()["platlib"])'; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; \
    C:\venv\Scripts\python.exe -m pip show Pillow; \
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

USER ContainerUser
CMD ["C:\\venv\\Scripts\\python.exe", "-c", "import sys,os,site,importlib.util as u,subprocess; print('exe',sys.executable); print('prefix',sys.prefix,'base',sys.base_prefix); print('path',sys.path); print('usersite',site.getusersitepackages(),site.ENABLE_USER_SITE); print('pyvenv',open(os.path.join(sys.prefix,'pyvenv.cfg')).read().strip()); print('PIL',u.find_spec('PIL')); subprocess.run([sys.executable,'--version'],check=True); import PIL; assert PIL.__version__=='10.4.0' or os.path.exists(r'C:\\venv\\Lib\\site-packages\\PIL'), PIL.__version__"]
