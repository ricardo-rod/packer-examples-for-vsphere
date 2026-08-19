#!/usr/bin/env python3
from glob import glob
from pathlib import Path

MISSING = object()
SKIP_NETWORK_FILES = (
    Path("/etc/cloud/cloud-init.disabled"),
    Path("/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg"),
    Path("/etc/cloud/cloud.cfg.d/subiquity-disable-cloudinit-networking.cfg"),
)


class ConfigError(Exception):
    pass


def merge(base, update):
    for key, value in update.items():
        if type(value) is dict and type(base.get(key)) is dict:
            merge(base[key], value)
        else:
            base[key] = value


def require_optional_boolean(config, key, expected):
    value = config.get(key, MISSING)
    if value is not MISSING and (type(value) is not bool or value is not expected):
        raise ConfigError(f"{key} has an invalid boolean policy")


def validate_config(config):
    if type(config) is not dict:
        raise ConfigError("effective cloud-init config is not a mapping")

    customization = config.get("disable_vmware_customization", MISSING)
    if type(customization) is not bool or customization is not False:
        raise ConfigError("disable_vmware_customization must be boolean false")

    datasources = config.get("datasource_list", MISSING)
    if type(datasources) is not list or not any(
        type(item) is str and item == "VMware" for item in datasources
    ):
        raise ConfigError("datasource_list must be a list containing VMware")

    datasource = config.get("datasource", {})
    if type(datasource) is not dict:
        raise ConfigError("datasource config is not a mapping")
    vmware = datasource.get("VMware", {})
    if type(vmware) is not dict:
        raise ConfigError("VMware datasource config is not a mapping")
    allow_raw_data = vmware.get("allow_raw_data", MISSING)
    if allow_raw_data is not MISSING and (
        type(allow_raw_data) is not bool or allow_raw_data is not True
    ):
        raise ConfigError("VMware allow_raw_data must be boolean true or absent")

    require_optional_boolean(config, "disable_network_activation", False)

    network = config.get("network", MISSING)
    if network is not MISSING:
        if type(network) is not dict:
            raise ConfigError("network config is not a mapping")
        network_policy = network.get("config", MISSING)
        if network_policy is not MISSING:
            if type(network_policy) is not str:
                raise ConfigError("network.config has an invalid type")
            raise ConfigError("network.config policy must be absent")


def validate_skip_network_state(paths, cmdline):
    if any(path.exists() for path in paths):
        raise ConfigError("a cloud-init skip-network state file is active")
    tokens = cmdline.split()
    if "network-config=disabled" in tokens or "cloud-init=disabled" in tokens:
        raise ConfigError("a cloud-init skip-network kernel policy is active")


def load_effective_config():
    from cloudinit import util

    config = {}
    paths = [Path("/etc/cloud/cloud.cfg")]
    paths.extend(Path(path) for path in sorted(glob("/etc/cloud/cloud.cfg.d/*.cfg")))
    for path in paths:
        if not path.is_file():
            continue
        parsed = util.load_yaml(path.read_text(encoding="utf-8"), default={})
        if type(parsed) is not dict:
            raise ConfigError("a cloud-init config fragment is not a mapping")
        merge(config, parsed)
    return config


def main():
    try:
        validate_config(load_effective_config())
        cmdline_path = Path("/proc/cmdline")
        cmdline = (
            cmdline_path.read_text(encoding="utf-8") if cmdline_path.is_file() else ""
        )
        validate_skip_network_state(SKIP_NETWORK_FILES, cmdline)
    except Exception:  # noqa: BLE001 - the readiness boundary must fail closed.
        print("VMware cloud-init readiness validation failed")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
