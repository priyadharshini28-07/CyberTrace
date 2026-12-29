from django import forms
from .models import Evidence, LogEntry

class EvidenceForm(forms.ModelForm):
    class Meta:
        model = Evidence
        fields = ['file_name', 'evidence_file', 'description']
        from .models import LogEntry

class LogForm(forms.ModelForm):
    class Meta:
        model = LogEntry
        fields = ['log_file']