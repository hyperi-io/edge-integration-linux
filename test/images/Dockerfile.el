# Target image for dnf distros.
# Bakes in python3, rsyslog and audit so each converge is config-only. Without weak
# dependencies EL 10 has no augenrules, which the role then installs. yum distros use
# Dockerfile.el-yum.
# BASE comes from matrix.yml.
ARG BASE
FROM ${BASE}
RUN dnf -y --setopt=install_weak_deps=False install python3 sudo rsyslog audit \
 && dnf clean all
