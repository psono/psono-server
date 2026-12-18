from rest_framework import serializers, exceptions
from ..fields import UUIDField
from ..models import API_Key_Secret, API_Key
from ..utils import user_has_rights_on_secret


class ReadAPIKeyInspectSerializer(serializers.Serializer):
    api_key_id = UUIDField(required=True)

    def validate(self, attrs: dict) -> dict:

        api_key_id = attrs.get("api_key_id")

        try:
            api_key = API_Key.objects.select_related("user").get(
                id=api_key_id, active=True, user__is_active=True
            )
        except API_Key.DoesNotExist:
            msg = "NO_PERMISSION_OR_NOT_EXIST"
            raise exceptions.ValidationError(msg)

        api_key_secrets = list(
            API_Key_Secret.objects.filter(api_key_id=api_key_id)
            .select_related("secret")
            .only("secret_id", "secret__write_date")
        )
        read_rights = user_has_rights_on_secret(
            api_key.user_id,
            [api_key_secret.secret_id for api_key_secret in api_key_secrets],
            read=True,
        )

        attrs["api_key_secrets"] = [
            api_key_secret
            for api_key_secret, can_read in zip(api_key_secrets, read_rights)
            if can_read
        ]
        attrs["api_key"] = api_key

        return attrs
