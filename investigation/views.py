
import hashlib

from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import HttpResponse

from .models import Evidence, LogEntry
from .forms import EvidenceForm, LogForm


def calculate_hash(file):
    sha256 = hashlib.sha256()
    file.open('rb')

    for chunk in file.chunks():
        sha256.update(chunk)

    file.close()
    return sha256.hexdigest()


def investigator_login(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')

        user = authenticate(
            request,
            username=username,
            password=password
        )

        if user:
            login(request, user)
            return redirect('dashboard')

        messages.error(request, 'Invalid Username or Password')

    return render(request, 'investigation/login.html')


def investigator_logout(request):
    logout(request)
    return redirect('login')


@login_required
def dashboard(request):
    evidences = Evidence.objects.all().order_by('-uploaded_at')
    logs = LogEntry.objects.all().order_by('-uploaded_at')

    return render(request, 'investigation/dashboard.html', {
        'evidences': evidences,
        'logs': logs,
        'total_evidence': evidences.count(),
        'total_logs': logs.count(),
        'high_risk': logs.filter(risk_level='High').count()
    })


@login_required
def upload_evidence(request):
    if request.method == 'POST':
        form = EvidenceForm(request.POST, request.FILES)

        if form.is_valid():
            form.save()
            messages.success(request, 'Evidence uploaded successfully.')
            return redirect('dashboard')
    else:
        form = EvidenceForm()

    return render(request, 'investigation/upload.html', {
        'form': form
    })


@login_required
def verify_evidence(request, evidence_id):
    evidence = get_object_or_404(Evidence, id=evidence_id)

    current_hash = calculate_hash(evidence.evidence_file)
    is_verified = current_hash == evidence.sha256_hash

    return render(request, 'investigation/verify.html', {
        'evidence': evidence,
        'current_hash': current_hash,
        'is_verified': is_verified
    })


@login_required
def analyze_logs(request):
    if request.method == 'POST':
        form = LogForm(request.POST, request.FILES)

        if form.is_valid():
            log_entry = form.save()

            keywords = [
                'failed login',
                'unauthorized',
                'access denied',
                'brute force',
                'malware',
                'suspicious'
            ]

            suspicious_lines = []
            total_lines = 0

            try:
                with log_entry.log_file.open('rb') as log_file:
                    for raw_line in log_file:
                        total_lines += 1
                        line = raw_line.decode(
                            'utf-8',
                            errors='ignore'
                        ).strip()

                        if any(word in line.lower() for word in keywords):
                            suspicious_lines.append(line)

                count = len(suspicious_lines)

                if count == 0:
                    risk = 'Low'
                elif count <= 5:
                    risk = 'Medium'
                else:
                    risk = 'High'

                log_entry.total_lines = total_lines
                log_entry.suspicious_count = count
                log_entry.risk_level = risk
                log_entry.analysis_result = '\n'.join(
                    suspicious_lines
                )
                log_entry.save()

            except OSError:
                messages.error(request, 'Unable to read log file.')
                log_entry.delete()
                return redirect('analyze_logs')

            return render(
                request,
                'investigation/logs.html',
                {
                    'log_entry': log_entry,
                    'suspicious_lines': suspicious_lines
                }
            )
    else:
        form = LogForm()

    return render(request, 'investigation/logs.html', {
        'form': form
    })


@login_required
def threat_detection(request):
    logs = LogEntry.objects.all().order_by('-uploaded_at')

    return render(request, 'investigation/threats.html', {
        'logs': logs,
        'high_risk': logs.filter(risk_level='High').count(),
        'medium_risk': logs.filter(risk_level='Medium').count(),
        'low_risk': logs.filter(risk_level='Low').count()
    })


@login_required
def investigation_timeline(request):
    evidences = Evidence.objects.all().order_by('-uploaded_at')
    logs = LogEntry.objects.all().order_by('-uploaded_at')

    events = []

    for evidence in evidences:
        events.append({
            'date': evidence.uploaded_at,
            'title': 'Evidence Uploaded',
            'description': evidence.file_name
        })

    for log in logs:
        events.append({
            'date': log.uploaded_at,
            'title': 'Log Analysis',
            'description': (
                f'{log.log_file.name} - '
                f'{log.risk_level} Risk'
            )
        })

    events.sort(key=lambda event: event['date'], reverse=True)

    return render(request, 'investigation/timeline.html', {
        'events': events
    })
@login_required
def generate_report(request):
    evidences = Evidence.objects.all().order_by('-uploaded_at')
    logs = LogEntry.objects.all().order_by('-uploaded_at')

    return render(request, 'investigation/report.html', {
        'evidences': evidences,
        'logs': logs,
        'high_risk': logs.filter(risk_level='High').count()
    })

