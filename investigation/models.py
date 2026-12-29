
from django.db import models

class Evidence(models.Model):

    file_name = models.CharField(max_length=255)

    evidence_file = models.FileField(
        upload_to='evidence/'
    )

    sha256_hash = models.CharField(
        max_length=64,
        blank=True
    )

    uploaded_at = models.DateTimeField(
        auto_now_add=True
    )

    description = models.TextField(
        blank=True
    )

    def __str__(self):
        return self.file_name

class LogEntry(models.Model):
    log_file = models.FileField(upload_to='logs/')
    uploaded_at = models.DateTimeField(auto_now_add=True)

    total_lines = models.PositiveIntegerField(default=0)
    suspicious_count = models.PositiveIntegerField(default=0)

    risk_level = models.CharField(
        max_length=20,
        default='Pending'
    )

    analysis_result = models.TextField(blank=True)

    def __str__(self):
        return self.log_file.name