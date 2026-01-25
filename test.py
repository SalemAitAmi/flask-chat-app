from flask import Flask, render_template, request, jsonify, session, redirect, url_for, g
from flask_socketio import SocketIO, emit, join_room
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import logging
import base64
import json
from utils import setup_logging, get_key, get_utc_timestamp
from db_management import ChatDatabase, db
from werkzeug.security import check_password_hash
from pathlib import Path

print("Testy Testy, this PC is so zesty")