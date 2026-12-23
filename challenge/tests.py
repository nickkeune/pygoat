import json
import os
import threading
import time
from unittest.mock import MagicMock, patch

import docker
from django.contrib.auth.models import User
from django.test import TestCase, override_settings

from challenge.models import Challenge, Lab, UserChallenge
from challenge.views import (
    LAB_OWNER_LABEL, _ensure_image_built, _resolve_build_path, _user_lab_lock, wait_for_health,
)


class DoItFastDockerTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice", password="pw")
        self.client.force_login(self.user)
        self.chal = Challenge.objects.create(
            name="do-it-fast", docker_image="img", docker_port=5050, start_port=1,
            end_port=2, flag="flag{x}", point=100,
        )

    def _mock_run(self, get_client, container_id="abc123", host_port="49153"):
        container = get_client.return_value.containers.run.return_value
        container.id = container_id
        container.ports = {"5050/tcp": [{"HostPort": host_port}]}
        return container

    @patch("challenge.views.get_docker_client")
    def test_start_uses_docker_sdk_and_docker_assigned_port(self, get_client):
        self._mock_run(get_client)
        resp = self.client.post("/challenge/do-it-fast")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["endpoint"], "http://localhost:49153")
        get_client.return_value.containers.run.assert_called_once_with(
            "img", detach=True, ports={"5050/tcp": None}
        )
        user_chal = UserChallenge.objects.get()
        self.assertEqual((user_chal.container_id, user_chal.port, user_chal.is_live), ("abc123", 49153, True))

    @patch("challenge.views.get_docker_client", return_value=None)
    def test_start_without_docker_returns_503(self, _client):
        self.assertEqual(self.client.post("/challenge/do-it-fast").status_code, 503)

    @patch("challenge.views.get_docker_client")
    def test_start_failure_removes_container(self, get_client):
        container = self._mock_run(get_client)
        container.ports = {}  # exited immediately, no port published
        self.assertEqual(self.client.post("/challenge/do-it-fast").status_code, 500)
        container.remove.assert_called_once_with(force=True)
        self.assertFalse(UserChallenge.objects.exists())

    @patch("challenge.views.get_docker_client")
    def test_running_challenge_is_reused(self, get_client):
        UserChallenge.objects.create(user=self.user, challenge=self.chal, container_id="old", port=49000, is_live=True)
        get_client.return_value.containers.get.return_value.status = "running"
        resp = self.client.post("/challenge/do-it-fast")
        self.assertEqual(resp.json()["message"], "already running")
        get_client.return_value.containers.run.assert_not_called()

    @patch("challenge.views.get_docker_client")
    def test_dead_challenge_container_is_replaced(self, get_client):
        UserChallenge.objects.create(user=self.user, challenge=self.chal, container_id="old", port=49000, is_live=True)
        dead = MagicMock(status="exited")
        get_client.return_value.containers.get.return_value = dead
        self._mock_run(get_client, container_id="new")
        resp = self.client.post("/challenge/do-it-fast")
        self.assertEqual(resp.json()["message"], "success")
        dead.remove.assert_called_once_with(force=True)
        self.assertEqual(UserChallenge.objects.get().container_id, "new")

    @patch("challenge.views.get_docker_client")
    def test_missing_challenge_container_is_replaced(self, get_client):
        UserChallenge.objects.create(user=self.user, challenge=self.chal, container_id="gone", port=49000, is_live=True)
        get_client.return_value.containers.get.side_effect = docker.errors.NotFound("x")
        self._mock_run(get_client, container_id="new")
        self.assertEqual(self.client.post("/challenge/do-it-fast").json()["message"], "success")

    @patch("challenge.views.get_docker_client")
    def test_stop_removes_container(self, get_client):
        UserChallenge.objects.create(
            user=self.user, challenge=self.chal, container_id="abc123", port=8001, is_live=True
        )
        container = get_client.return_value.containers.get.return_value
        resp = self.client.delete("/challenge/do-it-fast")
        self.assertEqual(resp.status_code, 200)
        container.remove.assert_called_once_with(force=True)
        self.assertFalse(UserChallenge.objects.get().is_live)

    @patch("challenge.views.get_docker_client", return_value=None)
    def test_stop_without_docker_keeps_challenge_live(self, _client):
        UserChallenge.objects.create(user=self.user, challenge=self.chal, container_id="abc", port=8001, is_live=True)
        self.assertEqual(self.client.delete("/challenge/do-it-fast").status_code, 503)
        self.assertTrue(UserChallenge.objects.get().is_live)

    @patch("challenge.views.get_docker_client")
    def test_stop_error_keeps_challenge_live(self, get_client):
        UserChallenge.objects.create(user=self.user, challenge=self.chal, container_id="abc", port=8001, is_live=True)
        get_client.return_value.containers.get.return_value.remove.side_effect = docker.errors.APIError("boom")
        self.assertEqual(self.client.delete("/challenge/do-it-fast").status_code, 500)
        self.assertTrue(UserChallenge.objects.get().is_live)


class CustomLabPermissionTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("bob", password="pw")
        self.staff = User.objects.create_user("admin", password="pw", is_staff=True)
        self.lab = Lab.objects.create(name="mine", build_location="dockerized_labs/xss_lab", port=5006)

    def post(self, url, data=None):
        return self.client.post(url, data=json.dumps(data or {}), content_type="application/json")

    def test_non_staff_cannot_create_update_or_delete(self):
        self.client.force_login(self.user)
        data = {"name": "x", "build_location": "dockerized_labs/xss_lab", "port": 1}
        self.assertEqual(self.post("/challenge/custom-labs/create/", data).status_code, 403)
        self.assertEqual(self.post(f"/challenge/custom-labs/update/{self.lab.id}/", data).status_code, 403)
        self.assertEqual(self.post(f"/challenge/custom-labs/delete/{self.lab.id}/").status_code, 403)
        self.assertTrue(Lab.objects.filter(pk=self.lab.pk).exists())

    def test_non_staff_can_still_list(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get("/challenge/custom-labs/list/").status_code, 200)

    def test_staff_cannot_use_paths_outside_lab_dirs(self):
        self.client.force_login(self.staff)
        for bad in ("/etc", "../../etc", "dockerized_labs/../pygoat", "introduction"):
            resp = self.post("/challenge/custom-labs/create/", {"name": "evil", "build_location": bad, "port": 80})
            self.assertEqual(resp.status_code, 400, bad)
        self.assertFalse(Lab.objects.filter(name="evil").exists())

    def test_staff_can_create_with_lab_dir(self):
        self.client.force_login(self.staff)
        resp = self.post("/challenge/custom-labs/create/",
                         {"name": "xss2", "build_location": "dockerized_labs/xss_lab", "port": 5006})
        self.assertEqual(resp.status_code, 200)

    def test_custom_labs_button_hidden_for_non_staff(self):
        self.client.force_login(self.user)
        self.assertNotContains(self.client.get("/"), 'id="custom-labs-btn"')
        self.client.force_login(self.staff)
        self.assertContains(self.client.get("/"), 'id="custom-labs-btn"')


class LabContainerTests(TestCase):
    def test_build_path_accepts_shipped_labs(self):
        for lab in ("dockerized_labs/xss_lab", "challenge/labs/bopla_lab"):
            self.assertTrue(os.path.isdir(_resolve_build_path(lab)))

    def test_build_removes_intermediate_containers(self):
        client = MagicMock()
        client.images.get.side_effect = docker.errors.ImageNotFound("x")
        _ensure_image_built(client, "xss_lab", "dockerized_labs/xss_lab")
        kwargs = client.images.build.call_args.kwargs
        self.assertTrue(kwargs["rm"])
        self.assertTrue(kwargs["forcerm"])

    def test_build_refuses_outside_path(self):
        client = MagicMock()
        client.images.get.side_effect = docker.errors.ImageNotFound("x")
        with self.assertRaises(ValueError):
            _ensure_image_built(client, "evil", "/etc")
        client.images.build.assert_not_called()

    def test_unhealthy_new_container_is_removed(self):
        container = MagicMock()
        container.attrs = {"State": {"Health": {"Status": "unhealthy"}}}
        with self.assertRaises(RuntimeError):
            wait_for_health(container)
        container.remove.assert_called_once_with(force=True)

    def test_unhealthy_existing_container_is_only_stopped(self):
        container = MagicMock()
        container.attrs = {"State": {"Health": {"Status": "unhealthy"}}}
        with self.assertRaises(RuntimeError):
            wait_for_health(container, remove_on_failure=False)
        container.stop.assert_called_once()
        container.remove.assert_not_called()

    def test_user_lab_lock_is_exclusive(self):
        order = []
        held = threading.Event()

        def first():
            with _user_lab_lock(42):
                held.set()
                time.sleep(0.3)
                order.append("first-done")

        def second():
            held.wait()
            with _user_lab_lock(42):
                order.append("second-in")

        threads = [threading.Thread(target=first), threading.Thread(target=second)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(order, ["first-done", "second-in"])


def _lab_container(name, status, owner_id):
    c = MagicMock()
    c.name, c.status = name, status
    c.labels = {LAB_OWNER_LABEL: str(owner_id)}
    return c


def _labelled_list(containers):
    """containers.list stand-in honouring the owner label filter."""
    def list_(all=False, filters=None):
        wanted = (filters or {}).get("label")
        return [c for c in containers if not wanted or f"{LAB_OWNER_LABEL}={c.labels[LAB_OWNER_LABEL]}" == wanted]
    return list_


def _containers_get(by_name):
    def get(name):
        if name in by_name:
            return by_name[name]
        raise docker.errors.NotFound("x")
    return get


@override_settings(LABS_PER_USER_LIMIT=1)
class LabQuotaTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("carol", password="pw")
        self.client.force_login(self.user)
        Lab.objects.create(name="xss_lab", build_location="dockerized_labs/xss_lab", port=5006)
        self.prefix = f"lab-u{self.user.pk}-"

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_stopped_labs_do_not_count_toward_limit(self, get_client, _traefik):
        client = get_client.return_value
        client.containers.list.side_effect = _labelled_list(
            [_lab_container(self.prefix + "sql_injection_lab", "exited", self.user.pk)]
        )
        client.containers.get.side_effect = _containers_get({"traefik_proxy": MagicMock()})
        new = client.containers.create.return_value
        new.attrs = {"State": {"Health": {"Status": "healthy"}}}
        resp = self.client.get("/challenge/start-lab/xss_lab/")
        self.assertEqual(resp.status_code, 200, resp.content)
        new.put_archive.assert_called_once()
        new.start.assert_called_once()

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_restarted_lab_failing_health_is_not_deleted(self, get_client, _traefik):
        client = get_client.return_value
        client.containers.list.side_effect = _labelled_list([])
        existing = _lab_container(self.prefix + "xss_lab", "exited", self.user.pk)
        existing.attrs = {"State": {"Health": {"Status": "unhealthy"}}}
        client.containers.get.return_value = existing
        resp = self.client.get("/challenge/start-lab/xss_lab/")
        self.assertEqual(resp.status_code, 500)
        existing.start.assert_called_once()
        existing.stop.assert_called_once()
        existing.remove.assert_not_called()
        client.containers.create.assert_not_called()

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_running_labs_count_toward_limit(self, get_client, _traefik):
        client = get_client.return_value
        client.containers.list.side_effect = _labelled_list(
            [_lab_container(self.prefix + "sql_injection_lab", "running", self.user.pk)]
        )
        client.containers.get.side_effect = docker.errors.NotFound("x")
        self.assertEqual(self.client.get("/challenge/start-lab/xss_lab/").status_code, 429)


@override_settings(LAB_DOMAIN="lvh.me", LAB_FORWARD_AUTH_URL="http://web:8000/auth/verify/")
class LabOwnershipTests(TestCase):
    def setUp(self):
        Lab.objects.create(name="xss_lab", build_location="dockerized_labs/xss_lab", port=5006)
        self.alice = User.objects.create_user("alice", password="pw")
        self.lookalike = User.objects.create_user("al.ice", password="pw")
        self.alice_bob = User.objects.create_user("alice-bob", password="pw")
        self.alice_lab = _lab_container(f"lab-u{self.alice.pk}-xss_lab", "running", self.alice.pk)
        self.alice_bob_lab = _lab_container(f"lab-u{self.alice_bob.pk}-xss_lab", "running", self.alice_bob.pk)
        self.containers = [self.alice_lab, self.alice_bob_lab]

    def _client(self, get_client):
        client = get_client.return_value
        client.containers.list.side_effect = _labelled_list(self.containers)
        by_name = {c.name: c for c in self.containers}
        by_name["traefik_proxy"] = MagicMock()
        client.containers.get.side_effect = _containers_get(by_name)
        client.networks.get.side_effect = docker.errors.NotFound("x")
        client.networks.list.return_value = []
        new = client.containers.create.return_value
        new.attrs = {"State": {"Health": {"Status": "healthy"}}}
        return client

    @patch("challenge.views.get_docker_client")
    def test_lookalike_and_prefix_users_see_only_their_labs(self, get_client):
        self._client(get_client)
        self.client.force_login(self.lookalike)
        self.assertEqual(self.client.get("/challenge/list-labs/").json()["labs"], [])
        self.assertEqual(self.client.get("/challenge/stop-lab/xss_lab/").status_code, 404)
        self.client.get("/challenge/stop-labs/")
        self.alice_lab.remove.assert_not_called()

        self.client.force_login(self.alice)
        labs = self.client.get("/challenge/list-labs/").json()["labs"]
        self.assertEqual([lab["name"] for lab in labs], [self.alice_lab.name])
        self.client.get("/challenge/stop-labs/")
        self.alice_lab.remove.assert_called_once()
        self.alice_bob_lab.remove.assert_not_called()

    @patch("challenge.views.get_docker_client")
    def test_container_without_owner_label_is_ignored(self, get_client):
        forged = _lab_container(f"lab-u{self.alice.pk}-sql_lab", "running", self.lookalike.pk)
        self.containers.append(forged)
        self._client(get_client)
        self.client.force_login(self.alice)
        self.client.get("/challenge/stop-labs/")
        forged.remove.assert_not_called()

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_lookalike_gets_own_container_on_own_network(self, get_client, _traefik):
        client = self._client(get_client)
        self.client.force_login(self.lookalike)
        resp = self.client.get("/challenge/start-lab/xss_lab/")
        self.assertEqual(resp.status_code, 200, resp.content)
        name = f"lab-u{self.lookalike.pk}-xss_lab"
        self.assertTrue(resp.json()["url"].startswith(f"http://{name}.lvh.me/?pygoat_lab_token="))
        net_name = f"pygoat-labs-u{self.lookalike.pk}"
        self.assertEqual(client.networks.create.call_args.args[0], net_name)
        kwargs = client.containers.create.call_args.kwargs
        self.assertEqual(kwargs["name"], name)
        self.assertEqual(kwargs["network"], net_name)
        self.assertEqual(kwargs["labels"][LAB_OWNER_LABEL], str(self.lookalike.pk))
        self.assertEqual(kwargs["labels"]["traefik.docker.network"], net_name)
        client.networks.create.return_value.connect.assert_called_once()

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_existing_container_owned_by_someone_else_is_refused(self, get_client, _traefik):
        self.alice_lab.labels = {LAB_OWNER_LABEL: str(self.lookalike.pk)}
        client = self._client(get_client)
        self.client.force_login(self.alice)
        self.assertEqual(self.client.get("/challenge/start-lab/xss_lab/").status_code, 409)
        client.containers.create.assert_not_called()

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_running_lab_reattaches_recreated_traefik(self, get_client, _traefik):
        client = self._client(get_client)
        network = MagicMock()
        client.networks.get.side_effect = None
        client.networks.get.return_value = network
        self.alice_lab.attrs = {"State": {"Health": {"Status": "healthy"}}}
        self.client.force_login(self.alice)
        resp = self.client.get("/challenge/start-lab/xss_lab/")
        self.assertEqual(resp.json()["status"], "ready", resp.content)
        network.connect.assert_called_once()

    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_native_traefik_without_container_still_starts_lab(self, get_client, _traefik):
        client = self._client(get_client)
        by_name = {c.name: c for c in self.containers}
        client.containers.get.side_effect = _containers_get(by_name)
        self.client.force_login(self.lookalike)
        resp = self.client.get("/challenge/start-lab/xss_lab/")
        self.assertEqual(resp.status_code, 200, resp.content)
        client.containers.create.assert_called_once()
        client.networks.create.return_value.connect.assert_not_called()

    @patch("challenge.views.issue_lab_access_token", return_value="tok")
    @patch("challenge.views.check_traefik_reachable", return_value=True)
    @patch("challenge.views.get_docker_client")
    def test_access_token_is_issued_after_lab_is_healthy(self, get_client, _traefik, make_token):
        client = self._client(get_client)
        new = client.containers.create.return_value

        def health(*args, **kwargs):
            make_token.assert_not_called()

        self.client.force_login(self.lookalike)
        with patch("challenge.views.wait_for_health", side_effect=health) as wait:
            resp = self.client.get("/challenge/start-lab/xss_lab/")
        self.assertEqual(resp.status_code, 200, resp.content)
        wait.assert_called_once_with(new, remove_on_failure=True)
        make_token.assert_called_once()
