# Target image for dnf distros.
# Bakes in python3, rsyslog and audit so each converge is config-only. Without weak
# dependencies EL 10 has no augenrules, which the role then installs. yum distros use
# Dockerfile.el-yum.
# BASE comes from matrix.yml.
ARG BASE
FROM ${BASE}
# Microsoft's package server answers a busy address with HTTP 429 for a while.
RUN for wait in 0 30 90; do \
      sleep "${wait}"; \
      dnf -y --setopt=install_weak_deps=False install python3 sudo rsyslog audit && break; \
    done \
 && dnf clean all
