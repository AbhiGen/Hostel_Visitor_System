# firebase.py
import firebase_admin
from firebase_admin import credentials, firestore

# Initialize Firebase only once
if not firebase_admin._apps:
    cred = credentials.Certificate("serviceAccount.json")
    firebase_admin.initialize_app(cred)

# Create the Firestore client
db = firestore.client()

# Users collection (used for authentication)
users_collection = db.collection("users")

# Note: We export both 'db' and 'users_collection' for use in app.py