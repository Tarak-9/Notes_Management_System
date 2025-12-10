from flask import Flask, redirect, url_for, render_template, request, session
from flask_mail import Mail, Message
import random
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadTimeSignature
from database import db
import bcrypt

app = Flask(__name__)
app.secret_key = 'notes@22'

# Serializer for token generation
s = URLSafeTimedSerializer(app.secret_key)

# simple in-memory placeholder (used by home if needed)
notes = []

twoStepVerification = True

SMTP_EMAIL = "chalapathitaraka@gmail.com"
SMTP_PASSWORD = "rhaj cpfh bogg zojl"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587

# Flask-Mail configuration (must be set before Mail(app))
app.config['MAIL_SERVER'] = SMTP_SERVER
app.config['MAIL_PORT'] = SMTP_PORT
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USE_SSL'] = False
app.config['MAIL_USERNAME'] = SMTP_EMAIL
app.config['MAIL_PASSWORD'] = SMTP_PASSWORD
app.config['MAIL_DEFAULT_SENDER'] = SMTP_EMAIL

mail = Mail(app)


# Generate a 6-digit OTP
def generate_otp():
    return str(random.randint(100000, 999999))


# Send OTP mail
def send_otp_email(name, email, otp):
    try:
        # Using Flask-Mail Message
        msg = Message('OTP for Verification', recipients=[email])
        msg.body = f"Hello {name}!\nYour OTP is: {otp}"
        mail.send(msg)
        return True
    except Exception as e:
        # log the exception for debugging
        print("Error sending email:", e)
        return False


@app.route('/')
def home():
    # show a landing/home page; if you prefer login as home, change template
    username = session.get('uname') or session.get('username')
    return render_template('home.html', notes=notes, username=username)


# Register
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # accept either 'name' or 'uname' from forms to be flexible
        username = request.form.get('name') or request.form.get('uname')
        email = request.form.get('email')
        password = request.form.get('password')

        if not (username and email and password):
            return render_template('register.html', msg='Please fill all fields.')

        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        cursor = db.cursor()
        cursor.execute('SELECT username FROM users WHERE email=%s', (email,))
        user = cursor.fetchone()
        if user:
            cursor.close()
            return render_template('register.html', msg='This Email is already registered.')

        cursor.execute("INSERT INTO users (username, email, password) VALUES (%s, %s, %s)", (username, email, hashed_password))
        db.commit()
        cursor.close()
        return redirect(url_for('login'))

    return render_template('register.html')


# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        if not (email and password):
            return render_template('login.html', error='Please provide email and password.')

        # fetch id, username, password so we can set user_id in session
        cursor = db.cursor()
        cursor.execute("SELECT id, username, password FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()

        # user will be a tuple (id, username, password) if exists
        if user and bcrypt.checkpw(password.encode('utf-8'), user[2].encode('utf-8')):
            # store essential session values BEFORE OTP so dashboard can use them later
            session['user_id'] = user[0]
            session['uname'] = user[1]
            session['username'] = user[1]  # keep both keys for compatibility with templates

            if twoStepVerification:
                otp = generate_otp()
                # use consistent key 'otp'
                session['otp'] = otp
                session['otp_from'] = 'login'
                session['email'] = email
                # send OTP
                if send_otp_email(user[1], email, otp):
                    return redirect(url_for('otpverify'))
                else:
                    # if OTP sending fails, clear OTP-related session keys to avoid confusion
                    session.pop('otp', None)
                    session.pop('otp_from', None)
                    # Do not clear user session entirely so they can try again; optional
                    return render_template('login.html', error='Unable to send OTP.')
            else:
                session['Verified Login'] = True
                return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error='Invalid credentials.')

    return render_template('login.html')


# logout
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# Forgot password
@app.route('/forgotpassword', methods=['GET', 'POST'])
def forgotpassword():
    if request.method == 'POST':
        email = request.form.get('email')

        cursor = db.cursor()
        cursor.execute("SELECT username FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            session['email'] = email
            token = s.dumps(email, salt='password-reset-salt')
            reset_url = url_for('resetpassword', token=token, _external=True)

            msg = Message('Password Reset Request', recipients=[email])
            msg.body = f'Click the link to reset your password: {reset_url}\n\nThis link will expire in 1 hour.'
            try:
                mail.send(msg)
            except Exception as e:
                print("Error sending reset email:", e)
                return render_template('forgotpassword.html', info="Unable to send reset link. Try again later.")

            return render_template('forgotpassword.html', info="Reset link sent to your email.")
        return render_template('forgotpassword.html', info="Email not registered.")

    return render_template('forgotpassword.html')


# Reset password
@app.route('/resetpassword/<token>', methods=['GET', 'POST'])
def resetpassword(token):
    try:
        email = s.loads(token, salt='password-reset-salt', max_age=3600)
        # store email in session to update password in POST
        session['email'] = email
    except SignatureExpired:
        return render_template('resetpassword.html', error="Token expired. Request a new link.")
    except BadTimeSignature:
        # token invalid
        return render_template('resetpassword.html', error="Invalid token. Request a new link.")
    except Exception as e:
        print("Token error:", e)
        return render_template('resetpassword.html', error="Invalid token. Request a new link.")

    if request.method == 'POST':
        new_password = request.form.get('new_password') or request.form.get('newpassword')
        confirm_password = request.form.get('confirm_password') or request.form.get('confirmpassword')

        if not (new_password and confirm_password):
            return render_template('resetpassword.html', token=token, info='Please fill both password fields.')

        if new_password == confirm_password:
            email = session.get('email')
            if not email:
                return render_template('resetpassword.html', token=token, info='Session expired. Request a new reset link.')

            hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

            cursor = db.cursor()
            cursor.execute("UPDATE users SET password = %s WHERE email = %s", (hashed_password, email))
            db.commit()
            cursor.close()
            session.pop('email', None)
            return redirect(url_for('login'))
        else:
            return render_template('resetpassword.html', token=token, info='Passwords do not match.')

    return render_template('resetpassword.html', token=token)


# OTP verification
@app.route('/otpverify', methods=['GET', 'POST'])
def otpverify():
    if request.method == 'POST':
        entered_otp = request.form.get('otp')
        if entered_otp and entered_otp == session.get('otp'):
            session.pop('otp', None)
            session['Verified Login'] = True
            return redirect(url_for('dashboard'))
        else:
            return render_template('otpverify.html', info='Invalid OTP.')

    return render_template('otpverify.html')


@app.route('/dashboard')
def dashboard():
    if 'Verified Login' in session and 'user_id' in session:
        user_id = session['user_id']
        cursor = db.cursor(dictionary=True)
        query = "SELECT * FROM notes WHERE user_id = %s ORDER BY created_at DESC"
        cursor.execute(query, (user_id,))
        user_notes = cursor.fetchall()
        cursor.close()
        return render_template('dashboard.html', username=session.get('uname'), notes=user_notes)
    return redirect(url_for('login'))


# Create a new note
@app.route('/createnote', methods=['POST'])
def create_note():
    if 'user_id' in session:
        title = request.form.get('title')
        content = request.form.get('content')
        user_id = session['user_id']

        cursor = db.cursor()
        cursor.execute(
            "INSERT INTO notes (user_id, title, content) VALUES (%s, %s, %s)",
            (user_id, title, content)
        )
        db.commit()
        cursor.close()
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


# Delete a note
@app.route('/deletenote/<int:note_id>')
def delete_note(note_id):
    if 'user_id' in session:
        cursor = db.cursor()
        cursor.execute(
            "DELETE FROM notes WHERE id=%s AND user_id=%s",
            (note_id, session['user_id'])
        )
        db.commit()
        cursor.close()
    return redirect(url_for('dashboard'))


# Edit an existing note
@app.route('/editnote/<int:note_id>', methods=['GET', 'POST'])
def edit_note(note_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    cursor = db.cursor(dictionary=True)

    if request.method == 'POST':
        new_title = request.form.get('title')
        new_content = request.form.get('content')

        cursor.execute(
            "UPDATE notes SET title=%s, content=%s WHERE id=%s AND user_id=%s",
            (new_title, new_content, note_id, session['user_id'])
        )
        db.commit()
        cursor.close()
        return redirect(url_for('dashboard'))

    cursor.execute(
        "SELECT * FROM notes WHERE id=%s AND user_id=%s",
        (note_id, session['user_id'])
    )
    note = cursor.fetchone()
    cursor.close()

    if note:
        return render_template('editnote.html', note=note)
    return redirect(url_for('dashboard'))


# Contact
@app.route('/contact')
def contact():
    return render_template('contact.html')


if __name__ == '__main__':
    print("🚀 Flask app starting on http://127.0.0.1:5000 ...")
    app.run(debug=True)
