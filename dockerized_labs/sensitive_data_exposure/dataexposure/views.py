from django.shortcuts import render, redirect
from django.contrib.auth.models import User
from django.contrib.auth.decorators import login_required
from django.contrib.auth import authenticate, login, logout
from django.http import JsonResponse, HttpResponse
from django.contrib import messages
from .models import UserData
from .forms import UserLoginForm, UserRegisterForm
import secrets


def index(request):
    # main landing pg
    return render(request, "index.html")


def about(request):
    # about pg nothing special
    return render(request, "about.html")


def login_view(request):
    if request.method == "POST":
        form = UserLoginForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data.get("username")
            password = form.cleaned_data.get("password")
            user = authenticate(username=username, password=password)
            if user is not None:
                login(request, user)
                messages.success(
                    request, f"Welcome back, {username}! You are now logged in."
                )
                return redirect("profile")
            else:
                messages.error(
                    request, "Invalid username or password. Please try again."
                )
    else:
        form = UserLoginForm()

    return render(request, "login.html", {"form": form})


def generate_api_key():
    return secrets.token_hex(16)


def create_user_data(user):
    # Only a hash of the API key is stored; the raw key is returned so it can
    # be shown to the user once.
    raw_key = generate_api_key()
    user_data = UserData(
        user=user,
        credit_card="4111111111111111",  # test visa card number
        ssn="123456789",  # not a real SSN
    )
    user_data.set_api_key(raw_key)
    user_data.save()
    return user_data, raw_key


def get_or_create_user_data(user):
    user_data = UserData.objects.filter(user=user).first()
    if user_data is None:
        user_data, _ = create_user_data(user)
    return user_data


def masked_user_data(user_data):
    return {
        "username": user_data.user.username,
        "credit_card": user_data.masked_credit_card,
        "ssn": user_data.masked_ssn,
    }


def register_view(request):
    if request.method == "POST":
        form = UserRegisterForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data.get("username")
            password = form.cleaned_data.get("password1")
            user = User.objects.create_user(username=username, password=password)

            _, raw_key = create_user_data(user)

            messages.success(
                request, f"Account created for {username}! You can now log in."
            )
            messages.info(
                request,
                f"Your API key is {raw_key}. Store it now; it will not be shown again.",
            )
            # Render instead of redirecting so the one-time key is consumed in
            # this response and never persisted in message storage.
            return render(request, "login.html", {"form": UserLoginForm()})
    else:
        form = UserRegisterForm()

    return render(request, "register.html", {"form": form})


@login_required
def profile_view(request):
    user_data = get_or_create_user_data(request.user)
    return render(
        request, "profile.html", {"user_data": masked_user_data(user_data)}
    )


@login_required
def api_data_view(request):
    user_data = get_or_create_user_data(request.user)
    return JsonResponse(masked_user_data(user_data))


# Intentionally insecure - for teaching purposes!
def all_users_data_view(request):
    # MAJOR SECURITY FLAW: This endpoint allows ANY user (even unauthenticated ones!)
    # to see ALL users' sensitive data!
    # This demonstrates why proper authentication/authorization is essential.

    # Note for students: Notice how there are no checks for who's requesting the data!

    all_users_data = []
    for user_data in UserData.objects.all():
        all_users_data.append(masked_user_data(user_data))

    # In a secure application, we would add:
    # if not request.user.is_authenticated or not request.user.is_staff:
    #     return JsonResponse({'error': 'Unauthorized'}, status=401)

    return JsonResponse({"users": all_users_data})


def logout_view(request):
    # simple logout nothing fancy
    logout(request)
    messages.info(request, "You have been logged out successfully.")
    return redirect("index")


def sensitive_data_exposure_lesson(request):
    # lessons page
    return render(request, 'lesson.html')

def health_check(request):
    return HttpResponse("OK", status=200)
