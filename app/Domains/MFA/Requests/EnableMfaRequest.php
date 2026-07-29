<?php

declare(strict_types=1);

namespace Domain\MFA\Requests;

use Illuminate\Foundation\Http\FormRequest;

class EnableMfaRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [
            'code' => ['required', 'string', 'size:6'],
        ];

    }

    public function messages(): array
    {
        return [
            'code.required' => 'The verification code is required.',
            'code.size' => 'The verification code must be exactly 6 characters.',
        ];
    }
}
