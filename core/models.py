"""
Database models for the Password Manager application.
Stores encrypted credentials securely using Fernet two-way encryption.
"""
from django.db import models
from django.contrib.auth.models import User
from cryptography.fernet import Fernet  # <-- THIS MUST BE UNCOMMENTED
from django.conf import settings
import base64
import hashlib


class StoredCredential(models.Model):
    """
    Model to store user credentials with strong encryption.
    Each credential is tied to a specific user via ForeignKey.
    
    CRITICAL SECURITY NOTES:
    - The encrypted_password field stores Fernet-encrypted text
    - The encryption key is derived from the user's password + Django SECRET_KEY
    - Never store decrypted passwords in the database
    - Each user has a unique encryption key derived from their credentials
    """
    user = models.ForeignKey(
        User, 
        on_delete=models.CASCADE, 
        related_name='credentials'
    )
    website_name = models.CharField(
        max_length=100, 
        help_text="Name of the website or service"
    )
    website_url = models.URLField(
        blank=True, 
        null=True, 
        help_text="Full URL of the website"
    )
    username_or_email = models.CharField(
        max_length=150, 
        help_text="Username, email, or account ID"
    )
    encrypted_password = models.TextField(
        help_text="Fernet-encrypted password (never stored in plain text)"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']
        verbose_name = "Stored Credential"
        verbose_name_plural = "Stored Credentials"
    
    def __str__(self):
        return f"{self.website_name} - {self.username_or_email}"
    
    @staticmethod
    def _get_user_encryption_key(user):
        """
        Derive a unique Fernet encryption key for a specific user.
        
        SECURITY EXPLANATION:
        - Uses SHA-256 hash of: user's password hash + Django's SECRET_KEY
        - This ensures the key is unique per user and cannot be derived without
          knowing the user's password or the server's secret key
        - The key is deterministic (same user -> same key) for consistent encryption
        
        Args:
            user: Django User object
            
        Returns:
            bytes: Base64-encoded 32-byte key suitable for Fernet
        """
        # Combine user's password hash (unique per user) with Django's secret key
        user_password_hash = user.password
        
        # Create a deterministic key material from user-specific data
        key_material = f"{user_password_hash}:{settings.SECRET_KEY}:{user.username}"
        
        # Hash the key material using SHA-256 to get 32 bytes (256 bits)
        key_hash = hashlib.sha256(key_material.encode()).digest()
        
        # Fernet expects a base64-encoded 32-byte key
        fernet_key = base64.urlsafe_b64encode(key_hash)
        
        return fernet_key
    
    def set_password(self, raw_password, user):
        """
        Encrypt and store the plain-text password.
        
        Args:
            raw_password (str): The plain-text password to encrypt
            user: The Django User object (must match self.user)
        """
        if user != self.user:
            raise ValueError("Cannot encrypt password for a different user")
        
        # Get the user's unique encryption key
        fernet_key = self._get_user_encryption_key(user)
        cipher = Fernet(fernet_key)
        
        # Encrypt the password: Fernet automatically adds authentication and timestamp
        encrypted = cipher.encrypt(raw_password.encode())
        
        # Store as text (Fernet returns base64-encoded bytes)
        self.encrypted_password = encrypted.decode()
    
    def get_password(self):
        """
        Decrypt and return the stored password.
        
        Returns:
            str: Decrypted plain-text password
            
        Raises:
            cryptography.fernet.InvalidToken: If decryption fails
        """
        # Get the user's unique encryption key
        fernet_key = self._get_user_encryption_key(self.user)
        cipher = Fernet(fernet_key)
        
        # Decrypt the stored password
        decrypted = cipher.decrypt(self.encrypted_password.encode())
        
        return decrypted.decode()
