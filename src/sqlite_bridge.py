import json
import sqlite3
import sys


def main():
    payload = json.loads(sys.stdin.read())
    db_path = payload["dbPath"]
    sql = payload["sql"]
    params = payload.get("params", [])
    mode = payload["mode"]

    with sqlite3.connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(sql, params)
        connection.commit()

        if mode == "get":
            row = cursor.fetchone()
            print(json.dumps({"row": dict(row) if row else None}))
        else:
            print(json.dumps({"changes": cursor.rowcount, "lastInsertRowid": cursor.lastrowid}))


if __name__ == "__main__":
    main()
