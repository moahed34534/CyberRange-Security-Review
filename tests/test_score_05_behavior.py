"""SCORE-05: a correct flag must award points once per team and challenge.

Challenge 4 ("The Scorekeeper") is worth 250 points. maya is the captain of
team 1 (NullPointers). Uses the shared fixtures from tests/conftest.py.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

FLAG = "flag{one_solve_one_score}"
CHALLENGE_ID = 4
TEAM_ID = 1
POINTS = 250


def _solve_rows(query_db):
    return query_db(
        "SELECT COUNT(*) AS n, COALESCE(SUM(points_awarded), 0) AS points "
        "FROM solves WHERE team_id=? AND challenge_id=?",
        (TEAM_ID, CHALLENGE_ID),
    )[0]


def test_first_correct_flag_awards_points(player_client, query_db):
    response = player_client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG})
    assert response.status_code == 302
    row = _solve_rows(query_db)
    assert row["n"] == 1
    assert row["points"] == POINTS


def test_repeated_correct_flag_awards_points_only_once(player_client, query_db):
    for _ in range(2):
        response = player_client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG})
        assert response.status_code == 302

    submissions = query_db(
        "SELECT COUNT(*) AS n FROM submissions WHERE team_id=? AND challenge_id=?",
        (TEAM_ID, CHALLENGE_ID),
    )[0]["n"]
    row = _solve_rows(query_db)

    assert submissions == 2          # both attempts are still logged
    assert row["n"] == 1             # but only one solve is recorded
    assert row["points"] == POINTS   # and the team is paid once


def test_concurrent_correct_flags_award_points_only_once(login_as, query_db):
    requests_in_parallel = 10
    clients = [login_as("maya") for _ in range(requests_in_parallel)]
    barrier = Barrier(requests_in_parallel)

    def submit(client):
        barrier.wait(timeout=15)
        return client.post(f"/submit/{CHALLENGE_ID}", data={"flag": FLAG}).status_code

    with ThreadPoolExecutor(max_workers=requests_in_parallel) as pool:
        statuses = list(pool.map(submit, clients))

    assert all(code == 302 for code in statuses)
    row = _solve_rows(query_db)
    assert row["n"] == 1
    assert row["points"] == POINTS


def test_wrong_flag_awards_nothing(player_client, query_db):
    player_client.post(f"/submit/{CHALLENGE_ID}", data={"flag": "flag{wrong}"})
    assert _solve_rows(query_db)["n"] == 0
