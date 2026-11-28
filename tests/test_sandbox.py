from types import SimpleNamespace

import pytest

from waldur_drim_agent import sandbox

PROBE = "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f"
OTHER = "1e1e1e1e-1e1e-4e1e-8e1e-1e1e1e1e1e1e"


def image(image_id, name, owner="p-admin", visibility="public", status="active"):
    return SimpleNamespace(
        id=image_id, name=name, owner=owner, visibility=visibility, status=status
    )


class FakeImages:
    def __init__(self, images):
        self.all = images

    def find_image(self, name_or_id, ignore_missing=True):
        found = [i for i in self.all if i.id == name_or_id or i.name == name_or_id]
        return found[0] if found else None

    def images(self, name=None):
        return [i for i in self.all if name is None or i.name == name]


def box_with(*images):
    box = sandbox.Sandbox("op" * 16, "overcloud", project_id="p-run", connect=lambda **kw: None)
    box.conn = SimpleNamespace(image=FakeImages(list(images)))
    return box


def test_an_image_is_found_by_id_or_by_a_unique_name():
    assert box_with(image(PROBE, "Rocky 9")).image_id(PROBE) == PROBE
    assert box_with(image(PROBE, "Rocky 9")).image_id("Rocky 9") == PROBE
    assert (
        box_with(image(PROBE, "Rocky 9", owner="p-run", visibility="private")).image_id("Rocky 9")
        == PROBE
    )


@pytest.mark.parametrize(
    "images",
    [
        # Someone published a second image under the configured name.
        [image(PROBE, "Rocky 9"), image(OTHER, "Rocky 9", owner="p-attacker", visibility="shared")],
        [image(PROBE, "Rocky 9"), image(OTHER, "Rocky 9")],
        # Shared into the project by someone else.
        [image(OTHER, "Rocky 9", owner="p-attacker", visibility="shared")],
        [image(OTHER, "Rocky 9", owner="p-attacker", visibility="community")],
        [image(PROBE, "Rocky 9", status="queued")],
        [],
    ],
)
def test_an_ambiguous_foreign_or_missing_image_is_refused(images):
    with pytest.raises(LookupError):
        box_with(*images).image_id("Rocky 9")


def test_an_id_of_a_foreign_image_is_refused():
    with pytest.raises(LookupError):
        box_with(image(OTHER, "x", owner="p-attacker", visibility="shared")).image_id(OTHER)


def test_a_409_on_image_delete_is_an_image_in_use_and_a_kept_base_is_tagged():
    from openstack import exceptions

    calls = []

    class Images:
        def delete_image(self, image_id, ignore_missing=True):
            raise exceptions.ConflictException("Image is in use")

        def update_image(self, image_id, **attrs):
            calls.append(("update", image_id, attrs))

        def add_tag(self, image_id, tag):
            calls.append(("tag", image_id, tag))

        def images(self, owner=None):
            return [
                SimpleNamespace(id="i1", name="db-1-disk-0-base", tags=["drim-base"]),
                SimpleNamespace(id="i2", name="other", tags=[]),
            ]

    box = sandbox.RecoveryTarget(
        "op" * 16, "overcloud", project_id="p-dr", connect=lambda **kw: None
    )
    box.conn = SimpleNamespace(image=Images())
    with pytest.raises(sandbox.ImageInUse):
        box.delete_image("i1")
    box.keep_image("i1", "db-1-disk-0-base")
    assert calls == [("update", "i1", {"name": "db-1-disk-0-base"}), ("tag", "i1", "drim-base")]
    assert box.base_images() == [("i1", "db-1-disk-0-base")]
