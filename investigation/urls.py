
from django.urls import path
from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),

    path('login/', views.investigator_login, name='login'),
    path('logout/', views.investigator_logout, name='logout'),

    path('upload/', views.upload_evidence, name='upload_evidence'),

    path(
        'verify/<int:evidence_id>/',
        views.verify_evidence,
        name='verify_evidence'
    ),

    path('logs/', views.analyze_logs, name='analyze_logs'),

    path(
        'threats/',
        views.threat_detection,
        name='threat_detection'
    ),

    path(
        'timeline/',
        views.investigation_timeline,
        name='investigation_timeline'
    ),

    path(
        'report/',
        views.generate_report,
        name='generate_report'
    ),
]
