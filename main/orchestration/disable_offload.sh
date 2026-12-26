#!/usr/bin/env bash

# Container -> space-separated list of interfaces requiring offload disabling.
declare -A OFFLOAD_INTERFACES=(
  [oqs-nginx]="eth0"
  [router]="eth0 eth1"
  [oqs-locust]="eth0"
)

disable_nic_offloading() {
  # Disables TSO/GSO/GRO on a container's interfaces via nsenter into its network namespace,
  # since these images do not ship ethtool and offloading can let TX segments exceed the MTU.
  local container="$1"
  local pid
  pid="$(docker inspect -f '{{.State.Pid}}' "${container}" 2>/dev/null)"

  if [[ -z "${pid}" || "${pid}" == "0" ]]; then
    log "ERROR: could not resolve PID for ${container}."
    return 1
  fi

  local iface
  for iface in ${OFFLOAD_INTERFACES[${container}]}; do
    if ! sudo -n nsenter -t "${pid}" -n ethtool -K "${iface}" tso off gso off gro off >/dev/null 2>&1; then
      log "ERROR: failed to disable tso/gso/gro on ${container}:${iface}."
      return 1
    fi
    log "Disabled tso/gso/gro on ${container}:${iface}."
  done
}

disable_all_nic_offloading() {
  local container
  for container in "${!OFFLOAD_INTERFACES[@]}"; do
    if ! disable_nic_offloading "${container}"; then
      return 1
    fi
  done
}
