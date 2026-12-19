#!/bin/bash
apt-get -y -qq update

apt-get -y -qq  install software-properties-common # installation of python3 and python3-pip
add-apt-repository ppa:deadsnakes/ppa
apt-get -y -qq update
apt-get -y -qq install python3
apt-get -y -qq install python3-pip # python3 and pip installed

apt-get -y -qq install git # installing git

python3 -m pip install -r requirements.txt #installing pip requirements

# Generate a per-install Django SECRET_KEY (read by pygoat/settings.py)
if [ ! -s .django_secret_key ]; then
    (umask 077 && python3 -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())" > .django_secret_key)
    if [ -n "$SUDO_USER" ]; then chown "$SUDO_USER" .django_secret_key; fi
fi
