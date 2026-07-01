FROM ubuntu:22.04

RUN apt-get update && \
    apt-get install -y openssh-server sudo curl vim net-tools && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir /var/run/sshd

# Requirement: Blue Team SSH credentials analyst / blue_team_rocks
RUN useradd -m -s /bin/bash analyst && \
    echo "analyst:blue_team_rocks" | chpasswd && \
    usermod -aG sudo analyst

# Allow password auth (lab only - never do this in production)
RUN sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    sed -i 's/PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config

EXPOSE 22

CMD ["/usr/sbin/sshd", "-D"]
