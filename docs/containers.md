# Containers

Containers share the host's kernel so auditd sees them too. By default we log what a container does to the host and leave out the commands run inside it.

To log those as well:

```yaml
hyperi_containers: true
```

## Why it's off by default

On a Kubernetes node each health check that runs a command is an event. 50 pods checked every 10 seconds make 432,000 a day, and none of them tells you anything. Most clusters have their own collection for what runs in a pod.

A host that runs two or three containers you care about is the opposite. Turn it on there.

## What each setting logs

The commands are the one difference:

| | Off (default) | On |
|---|---|---|
| A container mounts, enters a namespace or makes a device | logged, with [gaps](#what-it-cant-see) | logged, with the same gaps |
| A connection to a runtime's socket | logged | logged |
| A person runs `docker`, `podman`, `runc`, `crun`, `ctr` or `crictl` | logged | logged |
| The runtime's own programs replaced | logged | logged |
| Runtime and Kubernetes config under `/etc` changed on the host | logged | logged |
| A command run in a container | no, unless a person started it with Podman and their level logs their commands | logged as `container_exec` |

The `container` overlay adds the cluster's manifests, tokens and admin login, and its config outside `/etc`.

`container_escape` is the one to look at first. It logs the usual steps out of a container, and a container that starts and passes its health checks logs none. We counted that with Podman on Debian 13 and Rocky 9, and with Docker on Debian 13, Ubuntu 24.04 and Ubuntu 26.04. K3s is the exception below. Building an image does log it, as a build mounts things inside a container. One build and run made 22.

`container_escape` goes by a container's security label. On a host without SELinux that has a container runtime it goes by what the call does as well. With neither AppArmor nor SELinux on it goes by the call alone, and every container has the gaps listed below for a privileged one.

Install the runtime first. If you add one later, run the role again and reboot, as the rules are locked until then. K3s, RKE2, MicroK8s and Docker from a snap keep their runtime in a folder of their own, which these rules don't leave out. On K3s a container that starts logs 1 to 3 events. We haven't counted the others, or CRI-O. The ready-made files in `rules/` always have these rules, as a file can't look for a runtime.

`container_exec` needs AppArmor or SELinux on. Without either, turning the setting on logs nothing more and the role says so.

Ubuntu's 6.8 kernel, which 24.04 installs and 22.04 offers, has a fault: it takes a rule on an AppArmor label and never matches it. Kernels 5.15, 6.17 and 7.0 don't have it. On 6.8 we log by the call alone, with the same gaps, and `container_exec` logs nothing. 24.04's `linux-generic-hwe-24.04` package brings a 7.0 kernel, where rules on a label work.

When the role finds a container runtime and a kernel that can log by label, and the setting is off, it says so in the run's output.

## A service in a container

Take CoreDNS. What auditd sees depends on where it runs:

| CoreDNS runs | Config changes | Keys read | Commands |
|---|---|---|---|
| On the host | yes | no. The list names no key file for it, as it does for nginx | yes |
| In Docker or Podman, with its config in a host folder | yes, once you name the folder | no | with the setting on |
| In a Kubernetes pod | no. The change is in the API server, so read its audit log | no | with the setting on |

Name a container's config folder in `hyperi_linux_service_folders` ([configuration](configuration.md)). A rule on a host folder sees a write from inside the container as well, tested on Debian 13, Ubuntu 26.04 and Rocky 9.

## What it can't see

- An event doesn't name the container it came from, as the kernel has no field for it. It has the process number, and the security label on SELinux and AppArmor.
- On Debian and Ubuntu a privileged container has the host's own label once it's running, so these rules go by the call alone.
  - You see it start, as that makes the host's disk devices. You see it mount a disk or a folder of its own, and make a mount namespace.
  - You don't see it enter a namespace with `setns`, or make a mount namespace along with another kind. With a `mount` older than 2.39 you don't see a bind, read-only or `nosuid` mount either, unless it's BusyBox's. Runc's own calls look the same.
  - That holds for a container a service started. In one a person started with Podman a mount logs as `mount`, and a mount namespace doesn't log.
  - What it does to the host's files shows where a rule watches them.
- On Rocky and RHEL a privileged container has a label of its own (`spc_t`), so all of these log.
- A container has a `/proc` of its own. A privileged one changing a kernel setting such as `core_pattern` through it isn't seen on Debian or Ubuntu.
- An escape that tricks runc itself runs under runc's label, which the rule has to leave out. Disk devices still log.
- An account number in a container can match a different account on the host. 33 is `www-data` on Debian in both places.
- gVisor and Kata containers have their own kernel, so auditd never sees inside them.
- Snap apps, libvirt, LXD and browser sandboxes have labels of their own on Ubuntu and Debian. Their mounts and namespaces log as `container_escape` too, and their commands as `container_exec` with the setting on. We haven't counted how many that is.

## What the role changes for it

- The rules name AppArmor's labels for runc and crun, and the kernel rejects a label it hasn't loaded. So the role orders the audit rules after `apparmor.service` at boot.
- A rule on a socket is rejected when the socket's folder isn't there yet. The role has `systemd-tmpfiles` make the folder of each runtime it finds, with the mode the runtime uses.
