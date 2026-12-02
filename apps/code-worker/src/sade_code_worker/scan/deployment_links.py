"""Join a gateway rule that hands a request to a service with that service's deployment in the rule's environment.

A deployment comes from a deployment-run capture (sade-deploy-evidence): service, environment, version, the address
gateways use for it, and every route the running application registered. Each outside URL of an API then says:
  deployed       the deployment the rule forwards to registers this API
  not_deployed   it is found, and does not register this API
  configuration  which deployment the rule reaches is not known (no environment, no capture, or several match):
                 the path stands on the configuration files alone
"""

from sade_common.paths import make_path_key


def _agrees(target: dict | None, upstream: dict | None) -> bool | None:
    """True when an address field matches, False on a conflict, None when nothing can be compared."""
    if not target or not upstream:
        return None
    seen = False
    if "namespace" in target and "namespace" in upstream:
        if target["namespace"] != upstream["namespace"]:
            return False
        seen = True
    if "port" in target and "port" in upstream:
        if target["port"] != upstream["port"]:
            return False
        seen = True
    if "host" in target and "host" in upstream:
        mine, theirs = target["host"].lower(), upstream["host"].lower()
        short = mine.split(".")[0] == theirs.split(".")[0] and "." not in (mine if len(mine) < len(theirs) else theirs)
        if mine != theirs and not short:
            return False
        seen = True
    return True if seen else None


def _pick(deployments: list[dict], env: str | None, upstream: dict | None) -> tuple[dict | None, str | None]:
    if not deployments:
        return None, "no deployment capture for this service"
    candidates = [d for d in deployments if env is None or d["environment"] == env]
    if not candidates:
        return None, f"no deployment capture for this service in {env}"
    verdicts = [(d, _agrees(d["target"], upstream)) for d in candidates]
    candidates = [d for d, verdict in verdicts if verdict is not False]
    if env is None:
        # without the rule's environment only the forwarded address can say which deployment it reaches
        candidates = [d for d, verdict in verdicts if verdict is True]
        if not candidates:
            return None, "the rule names no environment and its address matches no deployment"
    if not candidates:
        return None, "the rule's address matches no deployment in " + str(env)
    if len(candidates) > 1:
        return None, "several deployments match the rule"
    return candidates[0], None


def link_deployments(analysis, deployments: list[dict], *, unverified_services: set[str]) -> None:
    """deployments: [{service, environment, deployment_version, build_sha256, target, routes}] from deploy captures."""
    if not deployments and not unverified_services:
        return
    by_service: dict[str, list[dict]] = {}
    for deployment in deployments:
        by_service.setdefault(deployment["service"], []).append(deployment)
    for index, api in enumerate(analysis.apis):
        service = api["service"]["name"]
        if not deployments and service not in unverified_services:
            continue
        urls = (api.get("exposure") or {}).get("urls") or []
        if not urls or not api["method"] or not api["path"]:
            continue
        key = (api["method"], make_path_key(api["path"], "declared"))
        for url in urls:
            forward = url.get("forward") or {}
            deployment, reason = _pick(by_service.get(service, []),
                                       forward.get("env") or url.get("env"), forward.get("upstream"))
            if deployment is None or deployment["routes"] is None:
                url["route_status"] = "configuration"
                url["route_status_reason"] = ("the deployed artifact could not be matched to CI"
                                              if service in unverified_services and not by_service.get(service)
                                              else reason or "the deployment capture lists no registered routes")
                continue
            url["deployment"] = {key_: deployment[key_] for key_ in ("environment", "deployment_version", "build_sha256")}
            if deployment["target"]:
                url["deployment"]["target"] = deployment["target"]
            if key not in deployment["routes"] and deployment.get("partial"):
                url["route_status"] = "configuration"
                url["route_status_reason"] = "the partial route capture does not establish absence"
                continue
            url["route_status"] = "deployed" if key in deployment["routes"] else "not_deployed"
            gateway_host = url.get("host")
            if url["route_status"] == "deployed" and gateway_host and deployment.get("observed_at"):
                gateway_key = (gateway_host.lower(), api["method"], make_path_key(url["path"], "declared"))
                if gateway_key in deployment.get("gateway_routes", ()):
                    url["gateway_observation"] = {"host": gateway_host, "observed_at": deployment["observed_at"]}
            if url["route_status"] == "not_deployed":
                analysis.inventory_issues.append({
                    "code": "GATEWAY_TARGET_NOT_REGISTERED", "at": f"/apis/{index}/exposure",
                    "detail": f"{url['path']} is forwarded to {api['service']['name']} in {deployment['environment']}, "
                              f"which does not register {api['method']} {api['path']}.",
                })
