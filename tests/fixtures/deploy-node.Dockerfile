FROM docker:28-dind AS engine
FROM ubuntu:24.04

RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    acl ca-certificates curl dbus git iproute2 iptables kmod openssh-server python3 sudo systemd util-linux \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY --from=engine /usr/local/bin/ /usr/local/bin/
COPY --from=engine /usr/local/libexec/docker/cli-plugins/ /usr/local/libexec/docker/cli-plugins/
COPY <<'UNIT' /etc/systemd/system/docker.service
[Unit]
After=network.target

[Service]
Type=notify
ExecStart=/usr/local/bin/dockerd --host=unix:///var/run/docker.sock --storage-driver=vfs --exec-opt native.cgroupdriver=systemd
Delegate=yes
KillMode=process

[Install]
WantedBy=multi-user.target
UNIT

RUN ln -s /usr/local/bin/docker /usr/bin/docker \
    && groupadd docker && groupadd bover \
    && useradd -m -s /bin/sh demo-admin \
    && usermod -p '*' demo-admin \
    && useradd -g bover -G docker -s /bin/sh -d /opt/apps bover \
    && install -d -m 0755 -o bover -g bover /opt/apps \
    && install -d -m 0700 -o demo-admin -g demo-admin /home/demo-admin/.ssh \
    && printf '%s\n' 'demo-admin ALL=(ALL) NOPASSWD: ALL' 'bover ALL=(root) NOPASSWD: /usr/local/bin/bover-helper' >/etc/sudoers.d/bover-fixture \
    && chmod 0440 /etc/sudoers.d/bover-fixture \
    && systemctl disable ssh.service ssh.socket \
    && systemctl enable docker.service

ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
