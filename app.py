from flask import Flask, request, jsonify
import base64
import binascii
import re

app = Flask(__name__)

# In-memory database
# user_id -> { password, nickname, comment }
users = {
    "TaroYamada": {
        "password": "PaSSwd4TY",
        "nickname": "たろー",
        "comment": "僕は元気です"
    }
}


def is_valid_user_id(user_id: str) -> bool:
    # 6 to 20 chars, half-width alphanumeric only
    return bool(re.fullmatch(r"[A-Za-z0-9]{6,20}", user_id))


def is_valid_password(password: str) -> bool:
    # 8 to 20 chars, printable ASCII except spaces/control chars
    if not (8 <= len(password) <= 20):
        return False
    return all(33 <= ord(ch) <= 126 for ch in password)


def has_invalid_profile_chars(text: str) -> bool:
    # For nickname/comment:
    # control chars are not allowed
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def get_auth_credentials():
    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Basic "):
        return None, None

    encoded_part = auth_header[6:]

    try:
        decoded = base64.b64decode(encoded_part).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None, None

    if ":" not in decoded:
        return None, None

    user_id, password = decoded.split(":", 1)
    return user_id, password


def authenticate():
    user_id, password = get_auth_credentials()

    if user_id is None or password is None:
        return None

    user = users.get(user_id)
    if user is None:
        return None

    if user["password"] != password:
        return None

    return user_id


def build_user_object(user_id: str):
    user = users[user_id]

    nickname = user.get("nickname")
    if nickname is None or nickname == "":
        nickname = user_id

    result = {
        "user_id": user_id,
        "nickname": nickname
    }

    comment = user.get("comment")
    if comment is not None and comment != "":
        result["comment"] = comment

    return result


@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json(silent=True)

    if data is None:
        data = {}

    user_id = data.get("user_id")
    password = data.get("password")

    # Required fields check
    if user_id is None or password is None:
        return jsonify({
            "message": "Account creation failed",
            "cause": "Required user_id and password"
        }), 400

    # Must be strings
    if not isinstance(user_id, str) or not isinstance(password, str):
        return jsonify({
            "message": "Account creation failed",
            "cause": "Incorrect character pattern"
        }), 400

    # Duplicate check
    if user_id in users:
        return jsonify({
            "message": "Account creation failed",
            "cause": "Already same user_id is used"
        }), 400

    # Length check
    if not (6 <= len(user_id) <= 20) or not (8 <= len(password) <= 20):
        return jsonify({
            "message": "Account creation failed",
            "cause": "Input length is incorrect"
        }), 400

    # Character check
    if not is_valid_user_id(user_id) or not is_valid_password(password):
        return jsonify({
            "message": "Account creation failed",
            "cause": "Incorrect character pattern"
        }), 400

    users[user_id] = {
        "password": password,
        "nickname": user_id,   # default nickname
        "comment": None
    }

    return jsonify({
        "message": "Account successfully created",
        "user": {
            "user_id": user_id,
            "nickname": user_id
        }
    }), 200


@app.route("/users/<user_id>", methods=["GET"])
def get_user(user_id):
    auth_user_id = authenticate()

    if auth_user_id is None:
        return jsonify({
            "message": "Authentication failed"
        }), 401

    if user_id not in users:
        return jsonify({
            "message": "No user found"
        }), 404

    return jsonify({
        "message": "User details by user_id",
        "user": build_user_object(user_id)
    }), 200


@app.route("/users/<user_id>", methods=["PATCH"])
def update_user(user_id):
    auth_user_id = authenticate()

    if auth_user_id is None:
        return jsonify({
            "message": "Authentication failed"
        }), 401

    if user_id not in users:
        return jsonify({
            "message": "No user found"
        }), 404

    if auth_user_id != user_id:
        return jsonify({
            "message": "No permission for update"
        }), 403

    data = request.get_json(silent=True)
    if data is None:
        data = {}

    # user_id / password cannot be updated
    if "user_id" in data or "password" in data:
        return jsonify({
            "message": "User update failed",
            "cause": "Not updatable user_id and password"
        }), 400

    has_nickname = "nickname" in data
    has_comment = "comment" in data

    if not has_nickname and not has_comment:
        return jsonify({
            "message": "User update failed",
            "cause": "Required nickname or comment"
        }), 400

    if has_nickname:
        nickname = data["nickname"]
        if not isinstance(nickname, str):
            return jsonify({
                "message": "User update failed",
                "cause": "String length limit exceeded or invalid character pattern"
            }), 400

        if len(nickname) > 30 or has_invalid_profile_chars(nickname):
            return jsonify({
                "message": "User update failed",
                "cause": "String length limit exceeded or invalid character pattern"
            }), 400

        if nickname == "":
            users[user_id]["nickname"] = user_id
        else:
            users[user_id]["nickname"] = nickname

    if has_comment:
        comment = data["comment"]
        if not isinstance(comment, str):
            return jsonify({
                "message": "User update failed",
                "cause": "String length limit exceeded or invalid character pattern"
            }), 400

        if len(comment) > 100 or has_invalid_profile_chars(comment):
            return jsonify({
                "message": "User update failed",
                "cause": "String length limit exceeded or invalid character pattern"
            }), 400

        if comment == "":
            users[user_id]["comment"] = None
        else:
            users[user_id]["comment"] = comment

    return jsonify({
        "message": "User successfully updated",
        "user": build_user_object(user_id)
    }), 200


@app.route("/close", methods=["POST"])
def close_account():
    auth_user_id = authenticate()

    if auth_user_id is None:
        return jsonify({
            "message": "Authentication failed"
        }), 401

    del users[auth_user_id]

    return jsonify({
        "message": "Account and user successfully removed"
    }), 200


@app.route("/", methods=["GET"])
def healthcheck():
    return jsonify({
        "message": "ok"
    }), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)