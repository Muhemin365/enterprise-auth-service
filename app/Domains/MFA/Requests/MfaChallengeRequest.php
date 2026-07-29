<?php

declare(strict_types=1);

namespace Domain\MFA\Requests;

use Illuminate\Foundation\Http\FormRequest;

class MfaChallengeRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'identifier' => ['required', 'string', 'size:40'],
            'code' => ['required', 'string'],
        ];
    }
}
