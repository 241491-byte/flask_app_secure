from flask import Flask, render_template, request, redirect, session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm, CSRFProtect
from flask_bcrypt import Bcrypt
from wtforms import StringField, PasswordField, TextAreaField
from wtforms.validators import DataRequired, Email, Length, Regexp, EqualTo

app = Flask(__name__)

# ── Configuration ──────────────────────────────────────────────
app.secret_key = "super_secret_key_ncsa_2026"
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///secureapp.db"
app.config['SESSION_COOKIE_SECURE']   = False  # Set True in production (HTTPS)
app.config['SESSION_COOKIE_HTTPONLY'] = True    # JS cannot access cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection layer
app.config['WTF_CSRF_ENABLED']        = True    # Enable CSRF globally

# ── Extensions ─────────────────────────────────────────────────
db     = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf   = CSRFProtect(app)

# ══════════════════════════════════════════════════════════════
# SECURITY PRACTICE 1 — SECURE INPUT HANDLING (WTForms)
# All forms use validators to prevent SQL Injection & XSS
# ══════════════════════════════════════════════════════════════

class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(message="Username is required."),
        Length(min=3, max=50, message="Username must be 3-50 characters."),
        Regexp("^[A-Za-z0-9_]*$", message="Only letters, numbers, underscores allowed.")
    ])
    email = StringField('Email', validators=[
        DataRequired(message="Email is required."),
        Email(message="Enter a valid email address."),
        Length(max=200)
    ])
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required."),
        Length(min=6, message="Password must be at least 6 characters.")
    ])
    confirm = PasswordField('Confirm Password', validators=[
        DataRequired(),
        EqualTo('password', message="Passwords must match.")
    ])

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(message="Username is required."),
        Length(min=3, max=50)
    ])
    password = PasswordField('Password', validators=[
        DataRequired(message="Password is required.")
    ])

class ContactForm(FlaskForm):
    name = StringField('Name', validators=[
        DataRequired(message="Name is required."),
        Length(min=2, max=100),
        Regexp("^[A-Za-z ]*$", message="Name can only contain letters and spaces.")
    ])
    email = StringField('Email', validators=[
        DataRequired(),
        Email(message="Enter a valid email address."),
        Length(max=200)
    ])
    subject = StringField('Subject', validators=[
        DataRequired(),
        Length(min=3, max=200)
    ])
    message = TextAreaField('Message', validators=[
        DataRequired(),
        Length(min=10, max=2000, message="Message must be 10-2000 characters.")
    ])

class PersonForm(FlaskForm):
    fname = StringField('First Name', validators=[
        DataRequired(message="First name is required."),
        Length(min=2, max=100),
        Regexp("^[A-Za-z ]*$", message="Only letters and spaces allowed.")
    ])
    lname = StringField('Last Name', validators=[
        DataRequired(message="Last name is required."),
        Length(min=2, max=100),
        Regexp("^[A-Za-z ]*$", message="Only letters and spaces allowed.")
    ])
    email = StringField('Email', validators=[
        DataRequired(message="Email is required."),
        Email(message="Enter a valid email address."),
        Length(max=200)
    ])

# ══════════════════════════════════════════════════════════════
# DATABASE MODELS
# ══════════════════════════════════════════════════════════════

class User(db.Model):
    id       = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(100), nullable=False, unique=True)
    email    = db.Column(db.String(200), nullable=False, unique=True)
    password = db.Column(db.String(200), nullable=False)  # stores hashed password

class ContactMessage(db.Model):
    id      = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name    = db.Column(db.String(100), nullable=False)
    email   = db.Column(db.String(200), nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    message = db.Column(db.String(2000), nullable=False)

class People(db.Model):
    sno   = db.Column(db.Integer, primary_key=True, autoincrement=True)
    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(200), nullable=False)

with app.app_context():
    db.create_all()

# ══════════════════════════════════════════════════════════════
# SECURITY PRACTICE 4 — SECURE ERROR HANDLING
# Custom error pages prevent information disclosure
# ══════════════════════════════════════════════════════════════

@app.errorhandler(404)
def not_found(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(error):
    return render_template('500.html'), 500

@app.errorhandler(403)
def forbidden(error):
    return render_template('403.html'), 403

# ══════════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════════

# ── HOME / RECORDS ────────────────────────────────────────────
@app.route('/', methods=['GET', 'POST'])
def home():
    if not session.get('logged_in'):
        return redirect('/login')
    form = PersonForm()
    if form.validate_on_submit():
        fname = form.fname.data
        lname = form.lname.data
        email = form.email.data
        new_person = People(fname=fname, lname=lname, email=email)
        db.session.add(new_person)
        db.session.commit()
        return redirect('/')
    allpeople = People.query.all()
    return render_template('index.html', form=form, allpeople=allpeople,
                           username=session.get('username'))

# ── UPDATE ────────────────────────────────────────────────────
@app.route('/update/<int:sno>', methods=['GET', 'POST'])
def update(sno):
    if not session.get('logged_in'):
        return redirect('/login')
    person = People.query.get_or_404(sno)
    form = PersonForm(obj=person)
    if form.validate_on_submit():
        person.fname = form.fname.data
        person.lname = form.lname.data
        person.email = form.email.data
        db.session.commit()
        return redirect('/')
    return render_template('update.html', form=form, allpeople=person,
                           username=session.get('username'))

# ── DELETE ────────────────────────────────────────────────────
@app.route('/delete/<int:sno>')
def delete(sno):
    if not session.get('logged_in'):
        return redirect('/login')
    person = People.query.get_or_404(sno)
    db.session.delete(person)
    db.session.commit()
    return redirect('/')

# ── REGISTER ──────────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if session.get('logged_in'):
        return redirect('/')
    form = RegisterForm()
    if form.validate_on_submit():            # validates + checks CSRF token
        username = form.username.data
        email    = form.email.data
        password = form.password.data

        # Check duplicates
        if User.query.filter_by(username=username).first():
            form.username.errors.append("Username already taken.")
        elif User.query.filter_by(email=email).first():
            form.email.errors.append("Email already registered.")
        else:
            # ── SECURITY PRACTICE 5: SECURE PASSWORD STORAGE ──
            # Hash password with bcrypt before saving — never store plain text
            hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
            new_user  = User(username=username, email=email, password=hashed_pw)
            db.session.add(new_user)
            db.session.commit()
            return render_template('register.html', form=form,
                                   success="Account created! You can now log in.")
    return render_template('register.html', form=form)

# ── LOGIN ─────────────────────────────────────────────────────
@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect('/')
    form  = LoginForm()
    error = None
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data

        # ── SECURITY PRACTICE 2: PARAMETERIZED QUERIES ──
        # SQLAlchemy ORM automatically uses parameterized queries
        # — no raw SQL, so SQL injection is prevented
        user = User.query.filter_by(username=username).first()

        # ── SECURITY PRACTICE 5: verify against bcrypt hash ──
        if user and bcrypt.check_password_hash(user.password, password):
            session['logged_in'] = True
            session['username']  = user.username
            return redirect('/')
        else:
            # Generic error — does not reveal whether username or password is wrong
            error = "Invalid credentials. Please try again."
    return render_template('login.html', form=form, error=error)

# ── CONTACT (protected) ───────────────────────────────────────
@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if not session.get('logged_in'):
        return redirect('/login')
    form    = ContactForm()
    success = None
    if form.validate_on_submit():
        name    = form.name.data
        email   = form.email.data
        subject = form.subject.data
        message = form.message.data
        msg = ContactMessage(name=name, email=email,
                             subject=subject, message=message)
        db.session.add(msg)
        db.session.commit()
        success = "Your message has been sent successfully!"
        form = ContactForm(formdata=None)    # reset form after submit
    return render_template('contact.html',
                           username=session['username'],
                           form=form, success=success)

# ── LOGOUT ────────────────────────────────────────────────────
@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

if __name__ == "__main__":
    app.run(debug=False)   # debug=False in production — never expose debug info