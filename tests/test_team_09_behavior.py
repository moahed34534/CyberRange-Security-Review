"""TEAM-09: a team's page and activity API must only be visible to its members.

maya is a member of team 1 (NullPointers), omar is a member of team 2
(PacketPirates). Uses the shared fixtures from tests/conftest.py.
"""


def test_non_member_cannot_read_other_team_activity(player_client):
    assert player_client.get("/api/team/2/activity").status_code == 403


def test_non_member_cannot_view_other_team_page(player_client):
    assert player_client.get("/team/2").status_code == 403


def test_member_can_read_own_team_activity(player_client):
    assert player_client.get("/api/team/1/activity").status_code == 200


def test_member_can_view_own_team_page(player_client):
    assert player_client.get("/team/1").status_code == 200


def test_other_team_is_protected_in_both_directions(player2_client):
    assert player2_client.get("/team/1").status_code == 403
    assert player2_client.get("/api/team/1/activity").status_code == 403
    assert player2_client.get("/team/2").status_code == 200
