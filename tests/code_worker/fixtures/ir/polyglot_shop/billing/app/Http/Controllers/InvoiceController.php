<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class InvoiceController
{
    public function show($id)
    {
        return ['id' => $id];
    }

    public function store(Request $request)
    {
        return ['email' => $request->input('email')];
    }
}
