import os
import unittest
from unittest.mock import patch

from flask import Flask, g
from werkzeug.exceptions import Conflict, Forbidden, NotFound

os.environ.setdefault("AUTH_OAUTH_SECRET", "unused-in-tests")

from neuroglancer_auth.model.api_key import APIKey
from neuroglancer_auth.model.base import db, r
from neuroglancer_auth.model.dataset import Dataset
from neuroglancer_auth.model.dataset_admin import DatasetAdmin
from neuroglancer_auth.model.group import Group
from neuroglancer_auth.model.user import User
from neuroglancer_auth.model.user_custom_name import UserCustomName
from neuroglancer_auth.model.user_group import UserGroup
from neuroglancer_auth.server import api_v1_bp


class DeactivationTest(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
        app.register_blueprint(api_v1_bp)
        self.app = app
        db.init_app(app)
        context = app.app_context()
        context.push()
        self.addCleanup(db.engine.dispose)
        self.addCleanup(context.pop)
        db.create_all()
        self.user = User.create_account("old@example.org", "Original", "PI", admin=True)

    def test_group_membership_cannot_be_added_after_deactivation(self):
        uid = self.user.id
        group_id = Group.add("test-group").id

        @self.app.before_request
        def authenticated():
            g.auth_token = "test"
            g.auth_user = {"id": uid + 1, "admin": True}

        client = self.app.test_client()
        path = f"{api_v1_bp.url_prefix}/group/{group_id}"
        with patch.object(r, "smembers", return_value=set()):
            response = client.post(f"{path}/user", json={"user_id": uid})
            self.assertEqual(response.status_code, 200)
            User.deactivate_user_account(uid)
            for route, field in (("user", "user_id"), ("service_account", "sa_id")):
                with self.subTest(route=route):
                    response = client.post(f"{path}/{route}", json={field: uid})
                    self.assertEqual(response.status_code, 409)
                    self.assertIsNone(UserGroup.get(group_id, uid))

    def test_anonymize_revoke_and_register_again(self):
        uid = self.user.id
        dataset = Dataset(name="test")
        db.session.add(dataset)
        db.session.flush()
        db.session.add_all([
            UserCustomName(user_id=uid, name="Alias"),
            APIKey(user_id=uid, key="persistent", description="Personal key"),
            DatasetAdmin(user_id=uid, dataset_id=dataset.id),
        ])
        db.session.commit()
        with (
            patch.object(r, "smembers", return_value={b"session"}) as members,
            patch.object(r, "pipeline") as pipeline,
            patch.object(r, "delete") as delete,
        ):
            User.deactivate_user_account(uid)
            members.assert_called_once_with(f"userid_{uid}")
            pipeline.return_value.delete.assert_called_once_with("token_session")
            pipeline.return_value.execute.assert_called_once()
            delete.assert_called_once_with("token_persistent")
        old = User.get_by_id(uid)
        self.assertTrue(old.deactivated)
        self.assertFalse(old.admin)
        self.assertFalse(old.pi)
        self.assertIsNone(old.created)
        self.assertNotEqual(old.public_name, "Original")
        for model in (UserCustomName, APIKey, DatasetAdmin):
            self.assertEqual(model.query.filter_by(user_id=uid).count(), 0)
        with self.assertRaises(Forbidden):
            old.generate_token()
        self.assertIsNone(User.get_by_email("old@example.org"))
        new = User.create_account("old@example.org", "New", "")
        self.assertNotEqual(new.id, uid)
        self.assertFalse(new.admin)

    def test_owned_service_account_blocks_changes(self):
        child = User(name="Service", email="service@serviceaccount", parent_id=self.user.id)
        db.session.add(child)
        db.session.commit()
        with self.assertRaises(Conflict):
            User.deactivate_user_account(self.user.id)
        self.assertEqual(self.user.email, "old@example.org")
        self.assertFalse(self.user.deactivated)
        with self.assertRaises(NotFound):
            User.deactivate_user_account(child.id)

    def test_endpoint_requires_a_different_superadmin(self):
        uid = self.user.id
        actor = {"id": uid, "admin": True}

        @self.app.before_request
        def authenticated():
            g.auth_token = "test"
            g.auth_user = actor

        client = self.app.test_client()
        path = f"{api_v1_bp.url_prefix}/user/{uid}/deactivate"
        self.assertEqual(client.post(path).status_code, 403)
        actor.update(id=uid + 1, admin=False)
        self.assertEqual(client.post(path).status_code, 403)
        actor["admin"] = True
        with patch.object(r, "smembers", return_value=set()):
            for _ in range(2):
                response = client.post(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), "success")
        self.assertTrue(User.get_by_id(uid).deactivated)

    def test_nested_service_account_blocks_deactivation_before_revocation(self):
        uid = self.user.id
        child = User(name="Child", email="child@serviceaccount", parent_id=uid)
        db.session.add(child)
        db.session.flush()
        child_id = child.id
        grandchild = User(
            name="Grandchild", email="grandchild@serviceaccount", parent_id=child_id
        )
        db.session.add(grandchild)
        db.session.flush()
        grandchild_id = grandchild.id
        db.session.add(APIKey(user_id=child_id, key="child-key"))
        db.session.commit()

        with patch.object(r, "execute_command") as redis_command:
            with self.assertRaisesRegex(Conflict, "nested service accounts"):
                User.deactivate_user_account(uid, delete_service_accounts=True)
            redis_command.assert_not_called()

        self.assertFalse(User.get_by_id(uid).deactivated)
        self.assertEqual(User.get_by_id(child_id).parent_id, uid)
        self.assertEqual(User.get_by_id(grandchild_id).parent_id, child_id)
        self.assertEqual(APIKey.get_by_key("child-key").user_id, child_id)

    def test_endpoint_deletes_only_owned_service_accounts_on_explicit_opt_in(self):
        uid = self.user.id
        other = User.create_account("admin@example.org", "Admin", "", admin=True)
        children = [
            User(name=name, email=f"{name}@serviceaccount", parent_id=parent)
            for name, parent in (("one", uid), ("two", uid), ("keep", other.id))
        ]
        db.session.add_all(children)
        db.session.flush()
        ids = [child.id for child in children]
        for child in children:
            db.session.add(APIKey(user_id=child.id, key=child.name))
        db.session.commit()

        @self.app.before_request
        def authenticated():
            g.auth_token = "test"
            g.auth_user = {"id": other.id, "admin": True}

        client = self.app.test_client()
        path = f"{api_v1_bp.url_prefix}/user/{uid}/deactivate"
        for value, status in ((False, 409), ("true", 400), (1, 400), (None, 400)):
            self.assertEqual(client.post(path, json={"delete_service_accounts": value}).status_code, status)
        with patch.object(r, "smembers", return_value=set()), patch.object(r, "delete") as delete:
            response = client.post(path, json={"delete_service_accounts": True})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json(), "success")
            self.assertCountEqual([c.args[0] for c in delete.call_args_list], ["token_one", "token_two"])
        self.assertTrue(User.get_by_id(uid).deactivated)
        self.assertIsNone(User.get_by_id(ids[0]))
        self.assertIsNone(User.get_by_id(ids[1]))
        self.assertEqual(User.get_by_id(ids[2]).parent_id, other.id)
        self.assertEqual([key.key for key in APIKey.query.all()], ["keep"])
