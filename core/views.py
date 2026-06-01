"""
Views for the Password Manager application.
Handles authentication, dashboard, credential management, and secure password decryption.
"""
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, authenticate, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_protect
from django.core.exceptions import ValidationError
from cryptography.fernet import InvalidToken
import secrets
import string
import json

from .forms import SignUpForm, LoginForm, CredentialForm
from .models import StoredCredential


def signup_view(request):
    """
    User registration view.
    Creates new user account and logs them in automatically.
    """
    if request.user.is_authenticated:
        return redirect('dashboard')
    
    if request.method == 'POST':
        form = SignUpForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, f'Welcome {user.username}! Your vault is ready.')
            return redirect('dashboard')
        else:
            for error in form.errors.values():
                messages.error(request, error)
    else:
        form = SignUpForm()
    
    return render(request, 'core/signup.html', {'form': form})


def login_view(request):
    """
    User login view with theme styling.
    """
    if request.user.is_authenticated:
        return redirect('dashboard')
    
    if request.method == 'POST':
        form = LoginForm(request, data=request.POST)
        if form.is_valid():
            username = form.cleaned_data.get('username')
            password = form.cleaned_data.get('password')
            user = authenticate(username=username, password=password)
            if user is not None:
                login(request, user)
                messages.success(request, f'Welcome back, {username}!')
                return redirect('dashboard')
        messages.error(request, 'Invalid username or password.')
    else:
        form = LoginForm()
    
    return render(request, 'core/login.html', {'form': form})


@login_required
def logout_view(request):
    """
    Log out the current user.
    """
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('login')


@login_required
def dashboard_view(request):
    """
    Main dashboard showing all stored credentials for the logged-in user.
    Passwords are masked by default; decryption happens via AJAX calls.
    """
    credentials = request.user.credentials.all()
    add_form = CredentialForm()
    
    context = {
        'credentials': credentials,
        'add_form': add_form,
        'total_count': credentials.count(),
    }
    return render(request, 'core/dashboard.html', context)


@login_required
@require_http_methods(["POST"])
@csrf_protect
def add_credential_view(request):
    """
    Add a new credential with encrypted password.
    Handles form submission and saves with user-bound encryption.
    """
    if request.method == 'POST':
        form = CredentialForm(request.POST)
        if form.is_valid():
            try:
                credential = form.save(user=request.user)
                messages.success(request, f'Credential for {credential.website_name} added successfully!')
            except Exception as e:
                messages.error(request, f'Error saving credential: {str(e)}')
        else:
            for field, errors in form.errors.items():
                for error in errors:
                    messages.error(request, f'{field}: {error}')
    
    return redirect('dashboard')


@login_required
@require_http_methods(["POST"])
@csrf_protect
def get_password_view(request, credential_id):
    """
    AJAX endpoint to securely decrypt and retrieve a password.
    
    SECURITY NOTES:
    - Requires user authentication
    - Validates that the credential belongs to the requesting user
    - Returns decrypted password ONLY for the authorized user
    - Uses POST method for security (not GET)
    - Errors are caught and returned as JSON to prevent exposure
    """
    # Get the credential, ensuring it belongs to the current user
    credential = get_object_or_404(StoredCredential, id=credential_id, user=request.user)
    
    try:
        # Decrypt the password using the user's unique encryption key
        decrypted_password = credential.get_password()
        
        return JsonResponse({
            'success': True,
            'password': decrypted_password
        })
    except InvalidToken:
        return JsonResponse({
            'success': False,
            'error': 'Unable to decrypt password. The encryption key may have changed.'
        }, status=500)
    except Exception as e:
        return JsonResponse({
            'success': False,
            'error': 'An error occurred while retrieving the password.'
        }, status=500)


@login_required
@require_http_methods(["POST"])
@csrf_protect
def delete_credential_view(request, credential_id):
    """
    Delete a stored credential.
    Requires POST request and user authorization.
    """
    credential = get_object_or_404(StoredCredential, id=credential_id, user=request.user)
    website_name = credential.website_name
    credential.delete()
    messages.success(request, f'Credential for {website_name} deleted successfully.')
    return redirect('dashboard')


@login_required
def generate_password_view(request):
    """
    AJAX endpoint to generate a cryptographically secure password.
    Uses Python's 'secrets' module (not random) for security.
    
    Query parameters:
        length (int): Password length (default: 16, min: 8, max: 64)
        use_uppercase (bool): Include uppercase letters (default: true)
        use_digits (bool): Include digits (default: true)
        use_special (bool): Include special characters (default: true)
    """
    # Get parameters from request
    try:
        length = int(request.GET.get('length', 16))
        length = max(8, min(64, length))
    except ValueError:
        length = 16
    
    use_uppercase = request.GET.get('use_uppercase', 'true').lower() == 'true'
    use_digits = request.GET.get('use_digits', 'true').lower() == 'true'
    use_special = request.GET.get('use_special', 'true').lower() == 'true'
    
    # Build character pool
    char_pool = string.ascii_lowercase
    
    if use_uppercase:
        char_pool += string.ascii_uppercase
    if use_digits:
        char_pool += string.digits
    if use_special:
        char_pool += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    # Ensure at least one character from each requested type
    password_chars = []
    password_chars.append(secrets.choice(string.ascii_lowercase))
    
    if use_uppercase:
        password_chars.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        password_chars.append(secrets.choice(string.digits))
    if use_special:
        password_chars.append(secrets.choice("!@#$%^&*()_+-=[]{}|;:,.<>?"))
    
    # Fill remaining length
    remaining_length = length - len(password_chars)
    if remaining_length > 0:
        for _ in range(remaining_length):
            password_chars.append(secrets.choice(char_pool))
    
    # Shuffle securely
    system_random = secrets.SystemRandom()
    system_random.shuffle(password_chars)
    
    generated_password = ''.join(password_chars)
    
    return JsonResponse({
        'success': True,
        'password': generated_password
    })


@login_required
@require_http_methods(["POST"])
@csrf_protect
def edit_credential_view(request, credential_id):
    """
    Edit an existing credential.
    """
    credential = get_object_or_404(StoredCredential, id=credential_id, user=request.user)
    
    if request.method == 'POST':
        form = CredentialForm(request.POST)
        if form.is_valid():
            try:
                credential.website_name = form.cleaned_data['website_name']
                credential.website_url = form.cleaned_data['website_url']
                credential.username_or_email = form.cleaned_data['username_or_email']
                
                new_password = form.cleaned_data['password']
                if new_password:
                    credential.set_password(new_password, request.user)
                
                credential.save()
                messages.success(request, f'Credential for {credential.website_name} updated successfully!')
                return redirect('dashboard')
            except Exception as e:
                messages.error(request, f'Error updating credential: {str(e)}')
        else:
            for field, errors in form.errors.items():
                for error in errors:
                    messages.error(request, f'{field}: {error}')
        
        return redirect('dashboard')
    
    return redirect('dashboard')