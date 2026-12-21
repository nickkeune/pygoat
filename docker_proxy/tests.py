import json
import unittest
from unittest import mock

from docker_proxy import proxy


def create_body(**overrides):
    spec = {
        "Image": "xss_lab",
        "Labels": {"traefik.enable": "true"},
        "HostConfig": {"Memory": 536870912, "NetworkMode": "my_network"},
        "NetworkingConfig": {"EndpointsConfig": {"my_network": {}}},
    }
    spec.update(overrides)
    return json.dumps(spec).encode()


class CreateContainerPolicyTests(unittest.TestCase):
    def authorize_create(self, body):
        return proxy.authorize("POST", "/v1.43/containers/create", "name=lab-a-xss_lab", body)

    def test_lab_container_allowed_and_labelled(self):
        _, body = self.authorize_create(create_body())
        labels = json.loads(body)["Labels"]
        self.assertEqual(labels[proxy.MANAGED_LABEL], "true")
        self.assertEqual(labels["traefik.enable"], "true")

    def test_challenge_container_with_random_host_port_allowed(self):
        self.authorize_create(create_body(
            Image="rupak2001/do-it-fast",
            HostConfig={"NetworkMode": "default", "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": ""}]}},
            NetworkingConfig=None,
        ))

    def test_privileged_rejected(self):
        with self.assertRaises(proxy.Denied):
            self.authorize_create(create_body(HostConfig={"Privileged": True}))

    def test_host_mounts_rejected(self):
        for host_config in (
            {"Binds": ["/:/host"]},
            {"Mounts": [{"Type": "bind", "Source": "/", "Target": "/host"}]},
            {"Devices": [{"PathOnHost": "/dev/sda"}]},
            {"CapAdd": ["SYS_ADMIN"]},
            {"PidMode": "host"},
            {"NetworkMode": "host"},
            {"NetworkMode": "container:web"},
            {"SecurityOpt": ["apparmor=unconfined"]},
            {"VolumesFrom": ["web"]},
            {"PortBindings": {"80/tcp": [{"HostPort": "22"}]}},
        ):
            with self.subTest(host_config=host_config), self.assertRaises(proxy.Denied):
                self.authorize_create(create_body(HostConfig=host_config))

    def test_empty_host_config_values_allowed(self):
        self.authorize_create(create_body(HostConfig={"Privileged": False, "Binds": None}))

    def test_case_variant_and_duplicate_keys_rejected(self):
        for body in (
            b'{"Image": "xss_lab", "hostconfig": {"Privileged": true}}',
            b'{"Image": "xss_lab", "HostConfig": {"privileged": true}}',
            b'{"Image": "xss_lab", "HostConfig": {"binds": ["/:/host"]}}',
            b'{"Image": "xss_lab", "HostConfig": {"networkmode": "host"}}',
            b'{"Image": "xss_lab", "HostConfig": {"PortBindings": {"80/tcp": [{"hostport": "22"}]}}}',
            b'{"Image": "xss_lab", "networkingconfig": {"endpointsconfig": {"docker_api": {}}}}',
            b'{"image": "alpine", "Image": "xss_lab"}',
            b'{"Image": "xss_lab", "HostConfig": {"Memory": 1}, "HostConfig": {"Privileged": true}}',
            b'{"Image": "xss_lab", "HostConfig": {"Memory": 1}, "hostConfig": {"Privileged": true}}',
        ):
            with self.subTest(body=body), self.assertRaises(proxy.Denied):
                self.authorize_create(body)

    def test_image_outside_allowlist_rejected(self):
        for image in ("alpine:3.20", "evil/image", "xss_lab@sha256:abc"):
            with self.subTest(image=image), self.assertRaises(proxy.Denied):
                self.authorize_create(create_body(Image=image))

    def test_other_network_rejected(self):
        with self.assertRaises(proxy.Denied):
            self.authorize_create(create_body(NetworkingConfig={"EndpointsConfig": {"docker_api": {}}}))


class RoutePolicyTests(unittest.TestCase):
    def test_unlisted_endpoints_rejected(self):
        for method, path in (
            ("POST", "/containers/abc/exec"),
            ("POST", "/exec/abc/start"),
            ("POST", "/containers/abc/attach"),
            ("GET", "/info"),
            ("POST", "/volumes/create"),
            ("POST", "/networks/create"),
            ("POST", "/plugins/pull"),
            ("GET", "/secrets"),
        ):
            with self.subTest(method=method, path=path), self.assertRaises(proxy.Denied):
                proxy.authorize(method, path, "", None)

    def test_container_list_limited_to_managed(self):
        query, _ = proxy.authorize("GET", "/v1.43/containers/json", "all=1", None)
        params = proxy.parse_qs(query)
        self.assertEqual(params["all"], ["1"])
        self.assertIn("pygoat.managed=true", json.loads(params["filters"][0])["label"])

    def test_unmanaged_container_hidden(self):
        with mock.patch.object(proxy, "is_managed", return_value=False):
            for method, path in (
                ("GET", "/containers/traefik_proxy/json"),
                ("POST", "/containers/web/stop"),
                ("PUT", "/containers/docker-proxy/archive"),
                ("DELETE", "/containers/web"),
            ):
                with self.subTest(method=method, path=path):
                    with self.assertRaises(proxy.Denied) as ctx:
                        proxy.authorize(method, path, "", None)
                    self.assertEqual(ctx.exception.status, 404)

    def test_managed_container_actions_allowed(self):
        with mock.patch.object(proxy, "is_managed", return_value=True):
            proxy.authorize("POST", "/v1.43/containers/lab-a-xss_lab/start", "", None)
            proxy.authorize("DELETE", "/v1.43/containers/lab-a-xss_lab", "force=True", None)
            proxy.authorize("PUT", "/v1.43/containers/lab-a-xss_lab/archive", "path=/app", b"tar")

    @mock.patch.object(proxy, "_image_labels", return_value=None)
    def test_build_and_pull_limited_to_lab_images(self, _):
        query, _ = proxy.authorize("POST", "/v1.43/build", "t=xss_lab&q=False&rm=True&forcerm=True", b"tar")
        labels = json.loads(proxy.parse_qs(query)["labels"][0])
        self.assertEqual(labels[proxy.MANAGED_LABEL], "true")
        proxy.authorize("POST", "/v1.43/images/create", "fromImage=rupak2001/do-it-fast&tag=latest", None)
        for path, query in (
            ("/build", "t=xss_lab&networkmode=host"),
            ("/build", "t=alpine:3.20"),
            ("/images/create", "fromImage=alpine&tag=latest"),
        ):
            with self.subTest(query=query), self.assertRaises(proxy.Denied):
                proxy.authorize("POST", path, query, None)

    def test_build_cannot_overwrite_unmanaged_image(self):
        with mock.patch.object(proxy, "_image_labels", return_value={}):
            for tag in ("pygoat-web", "traefik:latest"):
                with self.subTest(tag=tag), self.assertRaises(proxy.Denied):
                    proxy.authorize("POST", "/build", f"t={tag}", b"tar")
        with mock.patch.object(proxy, "_image_labels", return_value={proxy.MANAGED_LABEL: "true"}):
            proxy.authorize("POST", "/build", "t=xss_lab", b"tar")
