import os
import smtplib
from email.mime.text import MIMEText
from flask import Flask, render_template, request, redirect, flash, session, url_for
from extensions import db
from models import User
import bcrypt
import pyotp
from itsdangerous import URLSafeTimedSerializer

app = Flask(__name__)

# ================= CONFIG =================
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'mystrongsecretkey')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])


# ================= EMAIL FUNCTION =================
def send_email(receiver_email, subject, body):
    sender_email = "niyatichavan256@gmail.com"
    app_password = os.environ.get("EMAIL_PASS")  # remove before GitHub

    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = sender_email
    msg['To'] = receiver_email

    try:
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(sender_email, app_password)
        server.send_message(msg)
        server.quit()
        print("Email sent successfully")
    except Exception as e:
        print("Email error:", e)


# ================= LOGIN =================
@app.route("/", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email")
        password = request.form.get("password")

        user = User.query.filter_by(email=email).first()

        if user and bcrypt.checkpw(
            password.encode("utf-8"),
            user.password.encode("utf-8")
        ):
            otp_secret = pyotp.random_base32()
            user.otp_secret = otp_secret
            db.session.commit()

            totp = pyotp.TOTP(otp_secret)
            otp = totp.now()

            # ✅ SEND OTP EMAIL
            send_email(
                user.email,
                "OTP Verification",
                f"Your OTP is: {otp}"
            )

            session["otp_user"] = user.id
            return redirect(url_for("verify_otp"))

        flash("Invalid email or password")

    return render_template("login.html")


# ================= OTP VERIFY =================
@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():

    if "otp_user" not in session:
        return redirect(url_for("login"))

    user = User.query.get(session["otp_user"])

    if not user or not user.otp_secret:
        session.pop("otp_user", None)
        return redirect(url_for("login"))

    if request.method == "POST":

        entered_otp = request.form.get("otp")
        totp = pyotp.TOTP(user.otp_secret)

        if totp.verify(entered_otp):
            session.pop("otp_user", None)

            user.otp_secret = None
            db.session.commit()

            session["user_id"] = user.id
            session["user_name"] = user.name

            return redirect(url_for("dashboard"))

        flash("Invalid or expired OTP")

    return render_template("otp.html")


@app.route("/resend-otp")
def resend_otp():

    if "otp_user" not in session:
        return redirect(url_for("login"))

    user = User.query.get(session["otp_user"])

    if not user:
        return redirect(url_for("login"))

    # 🔐 Generate new OTP
    otp_secret = pyotp.random_base32()
    user.otp_secret = otp_secret
    db.session.commit()

    totp = pyotp.TOTP(otp_secret)
    otp = totp.now()

    # 📧 Send email
    send_email(
        user.email,
        "Resent OTP",
        f"Your new OTP is: {otp}"
    )

    flash("New OTP sent to your email 📩")
    return redirect(url_for("verify_otp"))


# ================= DASHBOARD =================
@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("dashboard.html", name=session.get("user_name"))


# ================= SIGNUP =================
@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        name = request.form.get("name")
        email = request.form.get("email")
        password = request.form.get("password")
        confirm_password = request.form.get("confirm_password")

        if password != confirm_password:
            flash("Passwords do not match!")
            return redirect(url_for("signup"))

        existing_user = User.query.filter_by(email=email).first()

        if existing_user:
            flash("Email already registered!")
            return redirect(url_for("signup"))

        hashed_password = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        )

        new_user = User(
            name=name,
            email=email,
            password=hashed_password.decode("utf-8")
        )

        db.session.add(new_user)
        db.session.commit()

        flash("Signup successful! Please login.")
        return redirect(url_for("login"))

    return render_template("signup.html")


# ================= FORGOT PASSWORD =================
@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form.get("email")
        user = User.query.filter_by(email=email).first()

        if user:
            token = serializer.dumps(email, salt="reset-password")
            reset_link = url_for("reset_password", token=token, _external=True)

            # ✅ SEND RESET LINK EMAIL
            send_email(
                user.email,
                "Password Reset",
                f"""
Hello,

Click the link below to reset your password:

{reset_link}

If you did not request this, ignore this email.
"""
            )

        flash("If the email exists, a reset link has been sent.")
        return redirect(url_for("login"))

    return render_template("forgot.html")


# ================= RESET PASSWORD =================
@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):

    try:
        email = serializer.loads(token, salt="reset-password", max_age=600)
    except:
        return "Reset link expired."

    if request.method == "POST":

        new_password = request.form.get("password")

        hashed = bcrypt.hashpw(
            new_password.encode("utf-8"),
            bcrypt.gensalt()
        )

        user = User.query.filter_by(email=email).first()
        user.password = hashed.decode("utf-8")

        db.session.commit()

        flash("Password reset successful!")
        return redirect(url_for("login"))

    return render_template("reset.html")


# ================= LOGOUT =================
@app.route("/logout")
def logout():

    session.clear()
    flash("Logged out successfully.")
    return redirect(url_for("login"))


# ================= RUN =================
if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    app.run(debug=True)