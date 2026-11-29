import { Controller, JsonController, Get, Param } from 'routing-controllers';
@Controller('/users')
export class UserController { @Get('/:id') getOne(@Param('id') id: number) { return { id }; } }
@JsonController('/teams')
export class TeamController { @Get('/') all() { return []; } }
