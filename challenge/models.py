from django.db import models
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError  # Import ValidationError


class Challenge(models.Model):
    id = models.AutoField(primary_key=True, unique=True)
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField()
    docker_image = models.CharField(max_length=100, unique=True)
    build_location = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Directory to build docker_image from when it is not present",
    )
    docker_port = models.IntegerField()
    start_port = models.IntegerField()
    end_port = models.IntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    point = models.IntegerField()
    difficulty = models.ForeignKey(
        "scoring.DifficultyLevel",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        help_text="Difficulty rating (affects score multiplier)",
    )

    def __str__(self):
        return self.name

    # Overriding default save method
    def save(self, *args, **kwargs):
        if self.start_port > self.end_port:
            raise ValidationError(
                "Start port should be less than end port"
            )  # Raise ValidationError if start_port is greater than end_port
        if not self.difficulty_id:
            from scoring.services import default_difficulty
            self.difficulty = default_difficulty()
        super(Challenge, self).save(*args, **kwargs)


class UserChallenge(models.Model):
    """
    This is a mapping of user to challenge with proper progress tracking
    This also allows us to reuse the created container for the user
    """

    id = models.AutoField(primary_key=True)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    challenge = models.ForeignKey(Challenge, on_delete=models.CASCADE)
    container_id = models.CharField(max_length=100)
    port = models.IntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_live = models.BooleanField(default=False)
    no_of_attempt = models.IntegerField(default=0)
    # SHA-256 of the random flag given to this user's current container
    flag_hash = models.CharField(max_length=64, blank=True, default="")
    is_solved = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.user.username} - {self.challenge.name}"


class Lab(models.Model):
    id = models.AutoField(primary_key=True, unique=True)
    name = models.CharField(max_length=100, unique=True)
    build_location = models.CharField(max_length=255)
    port = models.IntegerField()
    is_custom = models.BooleanField(default=True)
    difficulty = models.ForeignKey(
        "scoring.DifficultyLevel",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        help_text="Difficulty rating (affects score multiplier)",
    )

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        if not self.difficulty_id:
            from scoring.services import default_difficulty
            self.difficulty = default_difficulty()
        super(Lab, self).save(*args, **kwargs)


class LabCategoryMapping(models.Model):
    """Maps a lab to a sidebar category with display metadata."""
    CATEGORY_CHOICES = [
        ('owasp_2025', 'OWASP TOP 10 2025'),
        ('owasp_2021', 'OWASP TOP 10 2021'),
        ('owasp_2017', 'OWASP TOP 10 2017'),
        ('challenges', 'Challenges'),
    ]

    id = models.AutoField(primary_key=True)
    lab = models.ForeignKey(Lab, on_delete=models.CASCADE, related_name='category_mappings')
    category = models.CharField(max_length=20, choices=CATEGORY_CHOICES)
    subcategory = models.CharField(max_length=100, blank=True, default='')
    display_name = models.CharField(max_length=150)
    sort_order = models.IntegerField(default=0)
    overview_url_name = models.CharField(
        max_length=100, blank=True, default='',
        help_text='Django URL name for an overview page (e.g. supply_chain_failures)'
    )

    class Meta:
        ordering = ['category', 'sort_order']
        unique_together = [('lab', 'category', 'subcategory')]

    def __str__(self):
        return f"{self.lab.name} -> {self.category}/{self.display_name}"

