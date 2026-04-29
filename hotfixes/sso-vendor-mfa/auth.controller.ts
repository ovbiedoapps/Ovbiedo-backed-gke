import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  InternalServerErrorException,
  NotFoundException,
  Param,
  Post,
  Put,
  Query,
  Request,
  Res,
  UnauthorizedException,
  UseGuards,
  ValidationPipe,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiBearerAuth,
  ApiBody,
  ApiCreatedResponse,
  ApiExcludeEndpoint,
  ApiForbiddenResponse,
  ApiOkResponse,
  ApiOperation,
  ApiQuery,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import { CreateUserResponseDto } from 'src/auth/dtos/create-user-response.dto';
import { CreateUserDto } from 'src/auth/dtos/create-user.dto';
import { AuthService } from './auth.service';
import { AuthGuard } from '@nestjs/passport';
import { EmailDto, LoginDto } from './dtos/login.dto';
import { JwtGuards } from './jwt.guards';
import { CommonResponse } from 'src/helper/common.response';
import { v4 as uuidv4 } from 'uuid';
import { SendOtpDto } from './dtos/send-otp.dto';
import { VerifyOtpDto } from './dtos/verify-otp.dto';
import { VerifyForgetPassDto } from './dtos/verify-forgot-password.sto';
import { ForgetPassDto } from './dtos/forgot-password.dto';
import { CheckethusiastIdDto } from './dtos/check-ethusiastId.dto';
import { SendEmailOtpDto } from './dtos/send-email-otp.dto';
import { VerifyEmailOtpDto } from './dtos/verify-email-otp.dto';
import { InitiateChangePasswordDto } from './dtos/initiate-change-password.dto';
import { ChangePasswordDto } from './dtos/change-password.dto';
import { JwtRefreshAuthGuard } from './jwt-refresh.guard';
import { UpdateUserDto } from './dtos/update-user..dto';
import { UserEntity } from 'src/database/entities/user.entity';
import { UpdateUserAppsDto } from './dtos/update-user-app-code.dto';
import { ShortIdDto } from './dtos/short-id.dto';
import { CountryRepository } from 'src/repository/country/country.repository';
import { GoogleOAuthDto } from './dtos/google-oauth.dto';
import { AppleOAuthDto } from './dtos/apple-oauth.dto';

@ApiTags('Authentication')
@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly countryRepository: CountryRepository,
  ) { }

  @Post('unified/login')
  @HttpCode(200)
  async unifiedDashboardLogin(
    @Body() body: any,
    @Res({ passthrough: true }) res,
  ): Promise<any> {
    const identifier = String(body?.identifier || body?.username || '').trim();
    const password = String(body?.password || '');
    const twoFactorCode = body?.twoFactorCode
      ? String(body.twoFactorCode).trim()
      : '';
    const requireVendorAccess = body?.requireVendorAccess !== false;

    if (!identifier || !password) {
      throw new BadRequestException('Identifier and password are required');
    }

    const user = await this.authService.validateProfile(identifier, password);
    if (!user) {
      throw new UnauthorizedException('Invalid credentials');
    }

    if (!this.authService.hasDashboardAccess(user, requireVendorAccess)) {
      throw new UnauthorizedException('This account does not have dashboard access');
    }

    if (twoFactorCode) {
      await this.authService.verifyEmailOtp(user.email, twoFactorCode);
      return this.authService.issueDashboardLoginTokens(user, body?.deviceId);
    }

    await this.authService.sendEmailOtp(user.email);
    res.status(401);

    return {
      error: 'Enter the 6-digit sign-in code sent to your email.',
      requiresTwoFactor: true,
      challengeId: user.email,
      delivery: 'email',
    };
  }

  @Post('login/verify-email-2fa')
  @HttpCode(200)
  async verifyDashboardEmailTwoFactor(
    @Body() body: any,
  ): Promise<any> {
    const challengeId = String(body?.challengeId || body?.email || '').trim().toLowerCase();
    const verificationCode = String(body?.verificationCode || body?.otp || body?.code || '').trim();
    const requireVendorAccess = body?.requireVendorAccess !== false;

    if (!challengeId || !verificationCode) {
      throw new BadRequestException('Challenge id and verification code are required');
    }

    await this.authService.verifyEmailOtp(challengeId, verificationCode);

    const user = await this.authService.findDashboardUserByIdentifier(challengeId);
    if (!user) {
      throw new UnauthorizedException('Invalid dashboard login challenge');
    }

    if (!this.authService.hasDashboardAccess(user, requireVendorAccess)) {
      throw new UnauthorizedException('This account does not have dashboard access');
    }

    return this.authService.issueDashboardLoginTokens(user, body?.deviceId);
  }

  @UseGuards(AuthGuard('local'))
  @Post('login')
  @HttpCode(200)
  @ApiBody({ type: LoginDto })
  @ApiCreatedResponse({ type: CreateUserResponseDto })
  @ApiBadRequestResponse()
  async login(
    @Request() req,
    @Body(new ValidationPipe()) dto: LoginDto,
  ): Promise<any> {
    let newDeviceId = dto.deviceId;

    if (!newDeviceId) {
      newDeviceId = uuidv4();
    }

    if (req.user?.deviceId !== newDeviceId) {
      await this.authService.updateUserDeviceId(req.user, newDeviceId);
    }

    const userApps = req.user.userApps?.map(
      (app: { appCode: { code: any; name: any } }) => ({
        code: app.appCode?.code || '',
        appType: app.appCode?.name || '',
      }),
    );

    const user = req.user as UserEntity;

    // const country = req.user.country?.map(
    //   (country: { countryCode: { code: any; name: any } }) => ({
    //     code: country.countryCode?.code || '',
    //     name: country.countryCode?.name || '',
    //   }),
    // );

    const existingCountry = await this.countryRepository.findOne({
      code: req.user?.country?.code,
    });

    setImmediate(() => {
      this.authService.sendLoginEmail(user.email).catch((err) => {
        console.error('Login email send failed:', err.message);
      });
    });


    const tokens = await this.authService.getJwtTokens({
      email: req.user.email,
      id: req.user.id,
      slug: req.user.slug,
      phone: req.user.phone,
      firstName: req?.user?.firstName,
      middleName: req?.user?.middleName,
      lastName: req?.user?.lastName,
      companyName: req?.user?.company_name,
      ethusiastId: req.user.ethusiastId,
      userType: req.user?.userType?.name || '',
      country: req.user?.country?.code,
      deviceId: newDeviceId,
      apps: userApps,
      shortId: req.user?.shortId || '',
    });

    await this.authService.updateRtHash(req.user, tokens.refresh_token);

    return tokens;
  }

  // @ApiTags('Generate-ShortId')
  // @UseGuards(JwtGuards)
  // @ApiBearerAuth()
  @Post('generate-shortId')
  @ApiBody({ type: ShortIdDto })
  @ApiBadRequestResponse()
  async createShortId(
    @Body(new ValidationPipe())
    dto: ShortIdDto,
  ): Promise<CommonResponse> {
    const result = await this.authService.createShortId(dto);

    const response: CommonResponse = {
      statusCode: 200,
      message: 'Short Id',
      data: result,
    };

    return response;
  }

  @Post('signup')
  @ApiBody({ type: CreateUserDto })
  @ApiCreatedResponse({ type: CreateUserResponseDto })
  @ApiBadRequestResponse()
  async signUp(
    @Body(new ValidationPipe())
    body: CreateUserDto,
  ): Promise<CreateUserResponseDto> {
    try {
      const result = await this.authService.signUp(body);

      if (!result) {
        throw new BadRequestException('Bad input to sign up');
      }

      if (typeof result === 'string') {
        throw new BadRequestException(result);
      }

      const { user } = result;

      const tokens = await this.authService.getJwtTokens(result.user);
      await this.authService.updateRtHash(result.user, tokens?.refresh_token);

      const response: CreateUserResponseDto = {
        token: tokens?.token,
        refresh_token: tokens?.refresh_token,
        user: {
          email: user.email,
          slug: user.slug,
          id: user.id,
          firstName: user?.firstName,
          middleName: user?.middleName,
          lastName: user?.lastName,
          companyName: user?.company_name,
          ethusiastId: user.ethusiastId,
          userType: user.userType?.name || '',
          shortId: user.shortId || '',
        },
      };

      return response;
    } catch (error) {
      if (error instanceof BadRequestException) {
        throw new BadRequestException(error.message);
      } else {
        throw error;
      }
    }
  }

  // Google OAuth Endpoint
  @Post('google')
  @ApiBody({ type: GoogleOAuthDto })
  @ApiCreatedResponse({ type: CreateUserResponseDto })
  @ApiBadRequestResponse()
  async googleOauth(
    @Body(new ValidationPipe())
    body: GoogleOAuthDto,
  ) {
    try {
      const result = await this.authService.googleOauth(body);

      if (!result) {
        throw new BadRequestException('Bad input to sign up');
      }

      if (typeof result === 'string') {
        throw new BadRequestException(result);
      }

      if (!result.isSignUp) {
        return result.response;
      }

      const { user } = result.response as { user: UserEntity };

      const tokens = await this.authService.getJwtTokens(user);
      await this.authService.updateRtHash(user, tokens?.refresh_token);

      const response: CreateUserResponseDto = {
        token: tokens?.token,
        refresh_token: tokens?.refresh_token,
        user: {
          email: user.email,
          slug: user.slug,
          id: user.id,
          firstName: user?.firstName,
          middleName: user?.middleName,
          lastName: user?.lastName,
          companyName: user?.company_name,
          ethusiastId: user.ethusiastId,
          userType: user.userType?.name || '',
          shortId: user.shortId || '',
        },
      };

      return response;
    } catch (error) {
      if (error instanceof BadRequestException) {
        throw new BadRequestException(error.message);
      } else {
        throw error;
      }
    }
  }

  @Post('apple')
  @ApiBody({ type: AppleOAuthDto })
  @ApiCreatedResponse({ type: CreateUserResponseDto })
  @ApiBadRequestResponse()
  async appleOauth(
    @Body(new ValidationPipe())
    body: AppleOAuthDto,
  ) {
    try {
      const result = await this.authService.appleOauth(body);

      if (!result) {
        throw new BadRequestException('Bad input to sign up');
      }

      if (typeof result === 'string') {
        throw new BadRequestException(result);
      }

      if (!result.isSignUp) {
        return result.response;
      }

      const { user } = result.response as { user: UserEntity };

      const tokens = await this.authService.getJwtTokens(user);
      await this.authService.updateRtHash(user, tokens?.refresh_token);

      const response: CreateUserResponseDto = {
        token: tokens?.token,
        refresh_token: tokens?.refresh_token,
        user: {
          email: user.email,
          slug: user.slug,
          id: user.id,
          firstName: user?.firstName,
          middleName: user?.middleName,
          lastName: user?.lastName,
          companyName: user?.company_name,
          ethusiastId: user.ethusiastId,
          userType: user.userType?.name || '',
          shortId: user.shortId || '',
        },
      };

      return response;
    } catch (error) {
      if (error instanceof BadRequestException) {
        throw new BadRequestException(error.message);
      } else {
        throw error;
      }
    }
  }

  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @Post('update-apps')
  @ApiBody({ type: UpdateUserAppsDto })
  @ApiBadRequestResponse()
  async updateUserApps(
    @Request() req,
    @Body(new ValidationPipe())
    dto: UpdateUserAppsDto,
  ): Promise<CommonResponse> {
    const result = await this.authService.updateUserApps(
      req?.user?.ethusiastId,
      dto,
    );

    if (!result) {
      throw new BadRequestException('Error updating user apps');
    }

    if (typeof result === 'string') {
      throw new BadRequestException(result);
    }

    const response: CommonResponse = {
      statusCode: 200,
      message: 'User apps updated',
      data: result,
    };

    return response;
  }

  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @Put('update')
  @ApiOperation({ summary: "Update a user's details" })
  @ApiResponse({
    status: 200,
    description: 'User details updated',
  })
  @ApiResponse({ status: 404, description: 'User not found' })
  @ApiResponse({ status: 400, description: 'Error' })
  async updateUser(
    @Body(new ValidationPipe()) updateUserDto: UpdateUserDto,
    @Request() req,
  ): Promise<CommonResponse> {
    const result = await this.authService.updateUser(
      req.user?.ethusiastId,
      updateUserDto,
    );

    if (!result) {
      throw new BadRequestException('User not found');
    }

    const response: CommonResponse = {
      statusCode: 200,
      message: 'User details updated',
      data: result,
    };

    return response;
  }

  @ApiExcludeEndpoint()
  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @Put('admin/update/:ethusiastId')
  @ApiOperation({ summary: "Update a user's details" })
  @ApiResponse({
    status: 200,
    description: 'User details updated',
  })
  @ApiResponse({ status: 404, description: 'User not found' })
  @ApiResponse({ status: 400, description: 'Error' })
  async adminUpdateUser(
    @Param('ethusiastId') ethusiastId: string,
    @Body() updateUserDto: UpdateUserDto,
  ): Promise<CommonResponse> {
    const result = await this.authService.updateUser(
      ethusiastId,
      updateUserDto,
    );

    if (!result) {
      throw new BadRequestException('User not found');
    }

    const response: CommonResponse = {
      statusCode: 200,
      message: 'User details updated',
      data: result,
    };

    return response;
  }

  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @Get('profile')
  async getProfile(@Request() req): Promise<CommonResponse> {
    const user = this.sanitizeUser(req.user);
    user.country = req.user.country;

    const response: CommonResponse = {
      statusCode: 200,
      message: 'User profile retrieved successfully',
      data: user,
    };

    return response;
  }

  // @UseGuards(JwtGuards)
  // @ApiBearerAuth()
  @Get('ethusiast-profile/:ethusiastId')
  async fetchethusiastProfile(
    @Param('ethusiastId') ethusiastId: string,
  ): Promise<any> {
    return await this.authService.fetchethusiastProfile(ethusiastId);
  }

  @Get('ethusiast-profile-email/:email')
  async fetchethusiastProfileEmail(
    @Param('email') email: string,
  ): Promise<any> {
    return await this.authService.fetchethusiastProfileEmail(email);
  }

  @Get('ethusiast-profile-phone/:phone')
  async fetchethusiastProfilePhone(
    @Param('phone') phone: string,
  ): Promise<any> {
    return await this.authService.fetchethusiastProfilePhone(phone);
  }

  @Get('ethusiast-profile-shortId/:shortId')
  async fetchShortIdProfile(@Param('shortId') shortId: string): Promise<any> {
    return await this.authService.fetchShortIdProfile(shortId);
  }

  @Post('/send-otp')
  @ApiBody({ type: SendOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async sendOtp(@Body(new ValidationPipe()) body: SendOtpDto) {
    const result = await this.authService.sendOtp(body.phone);

    // if (!result) {
    //   throw new BadRequestException('User phone number does not exist');
    // }

    // const response: CommonResponse = {
    //   statusCode: 201,
    //   message: 'OTP sent successfully',
    //   data: result,
    // };

    return result;
  }

  @Post('/send-email-otp')
  @ApiBody({ type: SendEmailOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async sendEmailOtp(@Body(new ValidationPipe()) body: SendEmailOtpDto) {
    return await this.authService.sendEmailOtp(body.email);
  }

  @Post('/send-email-otp-without-user')
  @ApiBody({ type: SendEmailOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async sendEmailOtpWithoutUser(@Body(new ValidationPipe()) body: SendEmailOtpDto) {
    return await this.authService.sendEmailOtpWithoutUser(body.email);
  }

  @Post('/verify-email-otp-without-user')
  @ApiBody({ type: VerifyEmailOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async verifyEmailOtpWithoutUser(@Body(new ValidationPipe()) body: VerifyEmailOtpDto) {
    const result = await this.authService.verifyEmailOtpWithoutUser(body.email, body.otp);

    if (!result) {
      throw new BadRequestException('Invalid or Expired OTP');
    }

    if (typeof result === 'string') {
      throw new BadRequestException(result);
    }

    const response: CommonResponse = {
      statusCode: 201,
      message: 'Email OTP verified successfully',
      data: result,
    };

    return response;
  }

  @Post('/send-email-phone-otp')
  @ApiBody({ type: SendEmailOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async sendOtpToEmailAndPhone(
    @Body(new ValidationPipe()) body: SendEmailOtpDto,
  ) {
    return await this.authService.sendOtpToEmailAndPhone(body.email);
  }

  @Post('/verify-otp')
  @ApiBody({ type: VerifyOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async verifyOtp(@Body(new ValidationPipe()) body: VerifyOtpDto) {
    const result = await this.authService.verifyOtp(body.phone, body.otp);

    if (!result) {
      throw new BadRequestException('User phone number does not exist');
    }

    if (typeof result === 'string') {
      throw new BadRequestException(result);
    }

    const response: CommonResponse = {
      statusCode: 201,
      message: 'OTP verified successfully',
      data: this.sanitizeUser(result),
    };

    return response;
  }

  @Post('/verify-email-otp')
  @ApiBody({ type: VerifyEmailOtpDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async verifyEmailOtp(@Body(new ValidationPipe()) body: VerifyEmailOtpDto) {
    const result = await this.authService.verifyEmailOtp(body.email, body.otp);

    if (!result) {
      throw new BadRequestException('Invalid or Expired OTP');
    }

    if (typeof result === 'string') {
      throw new BadRequestException(result);
    }

    const response: CommonResponse = {
      statusCode: 201,
      message: 'Email OTP verified successfully',
      data: this.sanitizeUser(result),
    };

    return response;
  }

  @Post('forgetPassword')
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async forgetPassword(
    @Body(new ValidationPipe()) dto: ForgetPassDto,
  ): Promise<any> {
    return await this.authService.forgetPassword(dto.email);

    // if (!userVal) throw new BadRequestException();

    // return {
    //   message: 'Email has be sent successfully',
    // };
  }

  @Post('verifyForgetPassword')
  @ApiBadRequestResponse()
  async verifyForgetPassword(
    @Body(new ValidationPipe()) dto: VerifyForgetPassDto,
  ): Promise<any> {
    return await this.authService.verifyForgetPassword(dto);

    // if (!userVal) throw new BadRequestException();

    // if (typeof userVal === 'string') {
    //   throw new BadRequestException(userVal);
    // }

    // return {
    //   message: 'Password has been changed successfully',
    // };
  }

  @Post('check-ethusiast-id')
  @ApiOperation({ summary: 'Check if ethusiast ID exists' })
  @ApiBody({ type: CheckethusiastIdDto })
  @ApiResponse({ status: 200, description: 'The check was successful.' })
  @ApiResponse({ status: 400, description: 'Bad Request.' })
  @ApiResponse({ status: 404, description: 'ethusiast Id does not exist.' })
  async checkIfethusiastId(
    @Body(new ValidationPipe()) dto: CheckethusiastIdDto,
  ): Promise<boolean> {
    const exists = await this.authService.checkifethusiastId(dto.ethusiastId);

    if (exists === undefined) {
      throw new BadRequestException('Bad input to check ethusiast id exists');
    }

    if (exists === false) {
      throw new NotFoundException('ethusiast Id does not exist');
    }

    const response: any = {
      statusCode: 201,
      message: 'ethusiast Id verified successfully',
      data: exists,
    };

    return response;
  }

  @Post('initiate-change-password')
  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Initate change user password' })
  @ApiBody({ type: InitiateChangePasswordDto })
  @ApiResponse({ status: 200, description: 'OTP sent successfully' })
  @ApiResponse({ status: 400, description: 'Bad Request' })
  async initiateChangePassword(
    @Body(new ValidationPipe()) dto: InitiateChangePasswordDto,
    @Request() req,
  ): Promise<any> {
    const userVal: any = await this.authService.initiateChangePassword(
      req.user?.ethusiastId,
      dto,
    );

    if (!userVal) throw new BadRequestException();

    if (typeof userVal === 'string') {
      throw new BadRequestException(userVal);
    }

    return {
      statusCode: 200,
      message: 'OTP sent successfully',
    };
  }

  @Put('change-password')
  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Change user password' })
  @ApiBody({ type: ChangePasswordDto })
  @ApiResponse({ status: 200, description: 'Password changed successfully' })
  @ApiResponse({ status: 400, description: 'Bad Request' })
  async changePassword(
    @Body(new ValidationPipe()) dto: ChangePasswordDto,
    @Request() req,
  ): Promise<any> {
    const userVal: any = await this.authService.changePassword(
      req.user?.ethusiastId,
      dto,
    );

    if (!userVal) throw new BadRequestException();

    if (typeof userVal === 'string') {
      throw new BadRequestException(userVal);
    }

    return {
      statusCode: 200,
      message: 'Password changed successfully',
    };
  }

  @Post('/login-alert')
  @ApiBody({ type: EmailDto })
  @ApiResponse({ status: 201 })
  @ApiBadRequestResponse()
  async loginMail(@Body(new ValidationPipe()) body: EmailDto) {
    const result = await this.authService.loginMail(body);

    if (result === 'User does not exist') {
      throw new BadRequestException('User does not exist');
    } else if (result === 'App code not found') {
      throw new BadRequestException('App code not found');
    } else if (result === 'Error sending login email') {
      throw new InternalServerErrorException('Error sending login email');
    }

    return {
      statusCode: 200,
      message: 'Alert successfully sent',
    };
  }

  @Post('refresh')
  @ApiBearerAuth()
  @UseGuards(JwtRefreshAuthGuard)
  @ApiResponse({ status: 200, description: 'Access token successfully' })
  @ApiForbiddenResponse()
  async refreshToken(@Request() req) {
    return this.authService.refreshTokens(
      req.user?.ethusiastId,
      req.user?.refreshToken,
      req.user?.deviceId,
    );
  }

  @Post('logout')
  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @ApiResponse({ status: 200, description: 'Logout successful' })
  logout(@Request() req): Promise<boolean> {
    return this.authService.logout(req.user?.ethusiastId);
  }

  // @ApiExcludeEndpoint()
  @Delete('delete-account')
  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @ApiResponse({ status: 200, description: 'Logout successful' })
  remove(@Param('ethusiastId') ethusiastId: string): Promise<boolean> {
    return this.authService.deleteAccount(ethusiastId);
  }

  @ApiExcludeEndpoint()
  @UseGuards(JwtGuards)
  @ApiBearerAuth()
  @Get('search')
  @ApiOperation({ summary: 'Search for users by name or email' })
  @ApiQuery({
    name: 'query',
    type: String,
    required: true,
    description: 'Search query string',
  })
  @ApiResponse({
    status: 200,
    description: 'List of users matching the query',
    type: [UserEntity],
  })
  async searchUsers(@Query('query') query: string): Promise<CommonResponse> {
    const result = await this.authService.searchUsers(query);

    if (!result) {
      throw new BadRequestException('Error fetching results');
    }

    const response: CommonResponse = {
      statusCode: 200,
      message: 'Users fetched successfully.',
      data: result,
    };

    return response;
  }

  private sanitizeUser<T>(value: T): T {
    if (!value || typeof value !== 'object') {
      return value;
    }

    const sanitized = { ...(value as Record<string, unknown>) };
    delete sanitized.password;
    delete sanitized.otp;
    delete sanitized.otpExpiryDate;
    delete sanitized.emailOtp;
    delete sanitized.emailOtpExpiryDate;
    delete sanitized.refresh_token;
    delete sanitized.deviceId;
    delete sanitized.resetPasswordToken;
    delete sanitized.resetPasswordExpires;

    return sanitized as T;
  }
}
