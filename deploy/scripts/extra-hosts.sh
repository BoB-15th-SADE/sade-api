#!/bin/sh
# Names the containers cannot find in DNS (a closed network keeps broker names in the server's /etc/hosts, which
# containers do not read). SADE_EXTRA_HOSTS="kafka1.corp=10.0.0.5,kafka2.corp=10.0.0.6" adds them to this container's
# /etc/hosts, then runs the container's command. Used by backend (Kafka connection check) and vector (reading Kafka).
set -eu
for entry in $(printf '%s' "${SADE_EXTRA_HOSTS:-}" | tr ',;' '  '); do
  name=${entry%%=*}
  ip=${entry#*=}
  if [ "$name" = "$entry" ] || [ -z "$name" ] || [ -z "$ip" ] \
     || ! printf '%s' "$name" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' \
     || ! printf '%s' "$ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9A-Fa-f:]+$'; then
    echo "SADE_EXTRA_HOSTS: skipped \"$entry\" (write name=IP, separated by commas)" >&2
    continue
  fi
  line=$(printf '%s\t%s' "$ip" "$name")
  grep -qxF "$line" /etc/hosts || printf '%s\n' "$line" >> /etc/hosts
done
exec "$@"
