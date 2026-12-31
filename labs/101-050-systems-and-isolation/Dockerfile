# The lab's Linux box. Namespaces, control groups and seccomp are Linux kernel features,
# so on macOS or Windows the lab runs inside this container (Docker Desktop runs a Linux
# virtual machine, and this container uses that machine's kernel).
FROM python:3.12-slim-bookworm

# util-linux: unshare, nsenter, setpriv    iproute2: ip    libcap2-bin: capsh    procps: ps
RUN apt-get update \
    && apt-get install -y --no-install-recommends util-linux iproute2 libcap2-bin procps \
    && rm -rf /var/lib/apt/lists/*

# The system call filter is written with ctypes (isolab/sysfilter.py), so no seccomp
# library is installed. pytest is here so the lab's Linux tests can run in the box.
RUN pip install --no-cache-dir "pytest>=8,<10"

# An ordinary user, for the steps that show what an unprivileged process can do.
RUN useradd --uid 1000 --create-home learner

# The repository is mounted read-only, so Python must not try to write beside the code.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ISOLAB_IN_LAB_BOX=1
WORKDIR /repo/labs/101-050-systems-and-isolation
CMD ["bash"]
