# core/forms.py
"""
Django forms for user authentication and credential management.
All forms styled with Tailwind CSS classes for consistent orange/charcoal theme.
"""
from django import forms
from django.contrib.auth.models import User
from django.contrib.auth.forms import UserCreationForm, AuthenticationForm
from .models import StoredCredential


class SignUpForm(UserCreationForm):
    """
    Custom registration form with improved styling and validation.
    """
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'class': 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors',
            'placeholder': 'your@email.com'
        })
    )
    
    class Meta:
        model = User
        fields = ('username', 'email', 'password1', 'password2')
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Apply Tailwind classes to all form fields
        for field_name, field in self.fields.items():
            if 'class' not in field.widget.attrs:
                field.widget.attrs['class'] = 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors'
            field.widget.attrs['placeholder'] = field.label


class LoginForm(AuthenticationForm):
    """
    Custom login form with theme-consistent styling.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field_name, field in self.fields.items():
            field.widget.attrs['class'] = 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors'
            field.widget.attrs['placeholder'] = field.label


class CredentialForm(forms.ModelForm):
    """
    Form for adding/editing stored credentials.
    Does NOT store plain-text password - uses set_password method on save.
    """
    # Plain password field for input (not stored directly)
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'class': 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors',
            'placeholder': 'Enter password or use generator'
        }),
        label="Password"
    )
    
    class Meta:
        model = StoredCredential
        fields = ('website_name', 'website_url', 'username_or_email', 'password')
        widgets = {
            'website_name': forms.TextInput(attrs={
                'class': 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors',
                'placeholder': 'Google, GitHub, etc.'
            }),
            'website_url': forms.URLInput(attrs={
                'class': 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors',
                'placeholder': 'https://example.com'
            }),
            'username_or_email': forms.TextInput(attrs={
                'class': 'w-full px-4 py-2 rounded-lg bg-gray-800 border border-gray-700 text-white focus:outline-none focus:border-orange-500 transition-colors',
                'placeholder': 'username@example.com'
            }),
        }
    
    def save(self, user, commit=True):
        """
        Save the form data with encrypted password.
        
        Args:
            user: The authenticated Django User object
            commit: Whether to commit to database immediately
            
        Returns:
            StoredCredential: The saved credential instance
        """
        instance = super().save(commit=False)
        instance.user = user
        
        # Encrypt and store the password using the user's key
        plain_password = self.cleaned_data['password']
        instance.set_password(plain_password, user)
        
        if commit:
            instance.save()
        return instance