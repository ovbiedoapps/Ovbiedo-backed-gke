/* eslint-disable prettier/prettier */
/* eslint-disable @typescript-eslint/no-unused-vars */
import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  InternalServerErrorException,
  Logger,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import slugify from 'slugify';
import * as bcrypt from 'bcrypt';
import * as argon2 from 'argon2';
import { CreateUserDto } from 'src/auth/dtos/create-user.dto';
import { UserRepository } from 'src/repository/user/user.repository';
import { UserEntity } from 'src/database/entities/user.entity';
import { CountryRepository } from 'src/repository/country/country.repository';
import { AppCodeRepository } from 'src/repository/app-code/app_code.repository';
import { UserTypeRepository } from 'src/repository/user/user_type.repository';
import { JwtService } from '@nestjs/jwt';
import { JwtPayloadDto } from './dtos/response/jwt-payload.dto';
import { Helper } from 'src/helper/common.helper';
import { NotificationService } from 'src/notification/notification.service';
import { LessThan, MoreThanOrEqual } from 'typeorm';
import { VerifyForgetPassDto } from './dtos/verify-forgot-password.sto';
import { InitiateChangePasswordDto } from './dtos/initiate-change-password.dto';
import { ChangePasswordDto } from './dtos/change-password.dto';
import { EmailDto } from './dtos/login.dto';
import { UpdateUserDto } from './dtos/update-user..dto';
import { UpdateUserAppsDto } from './dtos/update-user-app-code.dto';
import { UserAppRepository } from 'src/repository/user-app/user-apps.repository';
import { AuthProviderRepository } from 'src/repository/auth-provider/auth-provider.repository';
import { UserAppEntity } from 'src/database/entities/user-app.entity';
import { ShortIdDto } from './dtos/short-id.dto';
import { CommonResponse } from 'src/helper/common.response';
import { EmailProvider } from 'src/utils/email.provider';
import { OtpNotificationRepository } from 'src/repository/notification/otp_notification.repository';
import { OtpNotificationEntity } from 'src/database/entities/otp_notification.entity';
import { GoogleOAuthDto } from './dtos/google-oauth.dto';
import axios from 'axios';
import { v4 as uuidv4 } from 'uuid';
import { AppleOAuthDto } from './dtos/apple-oauth.dto';
import * as crypto from 'crypto';

@Injectable()
export class AuthService {
  private logger = new Logger(AuthService.name);
  private JWT_SECRET = process.env.JWT_SECRET;
  private JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
  // COUNTRY_CODE removed - no longer needed for international usage

  constructor(
    private userRepository: UserRepository,
    private authProviderRepository: AuthProviderRepository,
    private readonly countryRepository: CountryRepository,
    private readonly appCodeRepository: AppCodeRepository,
    private readonly userTypeRepository: UserTypeRepository,
    private jwtService: JwtService,
    private readonly notificationService: NotificationService,
    private readonly userAppRepository: UserAppRepository,
    private readonly otpNotificationRepository: OtpNotificationRepository,
    private readonly emailProvider: EmailProvider,
  ) { }

  async validateProfile(username: string, password: string): Promise<any> {
    try {
      let user: UserEntity;
      const usernameInLowerCase = username?.toLowerCase();

      // Try email first
      user = await this.userRepository.findByEmail(usernameInLowerCase, {
        userType: true,
        userApps: {
          appCode: true,
        },
      });

      // Try phone number as simple string (no validation)
      if (!user) {
        user = await this.userRepository.findByPhone(username, {
          userType: true,
          userApps: {
            appCode: true,
          },
        });
      }

      // Try ethusiastId
      if (!user) {
        user = await this.userRepository.findByethusiastId(username, [
          'userType',
          'country',
          'appCode',
        ]);
      }

      // Try slug
      if (!user) {
        user = await this.userRepository.findOne(
          { slug: usernameInLowerCase },
          {
            userType: true,
            userApps: {
              appCode: true,
            },
          },
        );
      }

      if (user) {
        const passwordcheck = await bcrypt.compare(password, user.password);
        if (passwordcheck) {
          return user;
        }
        return null;
      }

      return undefined;
    } catch (error) {
      this.logger.error('Error in validateProfile:', error.stack);
      return undefined;
    }
  }

  private getDashboardAccessProfile(user: any) {
    const userApps = user?.userApps?.map(
      (app: { appCode: { code: any; name: any } }) => ({
        code: app.appCode?.code || '',
        appType: app.appCode?.name || '',
      }),
    ) || [];

    const normalizedApps = userApps
      .flatMap((app) => [app.code, app.appType])
      .filter(Boolean)
      .map((value) => String(value).toLowerCase());

    const userType = String(user?.userType?.name || '').toLowerCase();
    const hasAdminAccess = ['admin', 'super', 'support', 'operation'].some(
      (role) => userType.includes(role),
    );
    const hasVendorAccess = hasAdminAccess ||
      ['vendor', 'dashboard', 'ov', 'ovbiedo', 'business'].some((access) =>
        userType.includes(access) || normalizedApps.some((app) => app.includes(access)),
      );

    const appAccess = ['dashboard'];
    if (hasVendorAccess) appAccess.push('vendor');
    if (hasAdminAccess) appAccess.push('admin', 'operations', 'super-admin', 'feature-promos');

    return {
      userApps,
      sso: {
        dashboard: hasVendorAccess || hasAdminAccess,
        vendor: hasVendorAccess,
        admin: hasAdminAccess,
        operations: hasAdminAccess,
        superAdmin: hasAdminAccess,
      },
      appAccess,
    };
  }

  hasDashboardAccess(user: any, requireVendorAccess = false): boolean {
    const profile = this.getDashboardAccessProfile(user);
    return requireVendorAccess
      ? profile.sso.vendor || profile.sso.admin
      : profile.sso.dashboard || profile.sso.admin;
  }

  async findDashboardUserByIdentifier(identifier: string): Promise<any> {
    const normalizedIdentifier = identifier?.toLowerCase();
    let user: UserEntity;

    user = await this.userRepository.findByEmail(normalizedIdentifier, {
      userType: true,
      userApps: {
        appCode: true,
      },
      country: true,
    });

    if (!user) {
      user = await this.userRepository.findByPhone(identifier, {
        userType: true,
        userApps: {
          appCode: true,
        },
        country: true,
      });
    }

    if (!user) {
      user = await this.userRepository.findByethusiastId(identifier, [
        'userType',
        'country',
        'userApps',
        'userApps.appCode',
      ]);
    }

    if (!user) {
      user = await this.userRepository.findOne(
        { slug: normalizedIdentifier },
        {
          userType: true,
          userApps: {
            appCode: true,
          },
          country: true,
        },
      );
    }

    return user;
  }

  async issueDashboardLoginTokens(user: any, deviceId?: string): Promise<any> {
    let newDeviceId = deviceId;
    if (!newDeviceId) {
      newDeviceId = uuidv4();
    }

    if (user?.deviceId !== newDeviceId) {
      await this.updateUserDeviceId(user, newDeviceId);
    }

    const profile = this.getDashboardAccessProfile(user);
    const tokens = await this.getJwtTokens({
      email: user.email,
      id: user.id,
      slug: user.slug,
      phone: user.phone,
      firstName: user?.firstName,
      middleName: user?.middleName,
      lastName: user?.lastName,
      company_name: user?.company_name,
      ethusiastId: user.ethusiastId,
      userType: user?.userType,
      country: user?.country?.code || user?.country || '',
      deviceId: newDeviceId,
      apps: profile.userApps,
      shortId: user?.shortId || '',
    });

    await this.updateRtHash(user, tokens.refresh_token);

    return {
      ...tokens,
      sso: profile.sso,
      appAccess: profile.appAccess,
      user: {
        ...tokens.user,
        sso: profile.sso,
        appAccess: profile.appAccess,
        apps: profile.userApps,
      },
    };
  }

  // Phone validation methods removed - phone numbers are now treated as simple strings

  async createShortId(body: ShortIdDto): Promise<any> {
    try {
      const user = await this.userRepository.findByethusiastId(
        body.ethusiastId,
      );
      if (!user) {
        throw new NotFoundException(
          `User not found with ethusiastId: ${body.ethusiastId}`,
        );
      }

      let shortId = user.shortId;

      if (!user.shortId || user?.shortId?.length > 12) {
        const appCode = 'OV';
        shortId = Helper.generateShortIndividualID(
          body.phone,
          body.dob,
          body.countryCode,
          appCode,
        );

        user.shortId = shortId;
        await this.userRepository.save(user);
      }

      return shortId;
    } catch (error) {
      throw new BadRequestException(error);
    }
  }

  async signUp(
    body: CreateUserDto,
  ): Promise<
    { user: UserEntity } | string | undefined
  > {
    try {
      const {
        firstName,
        lastName,
        email,
        countryCode,
        phone,
        companyName,
        password,
        userType,
        appCode,
        homeAddress,
        dob,
        middleName,
        nickname,
        isAffiliated,
      } = body;

      const passwordRegex = /^[\s\S]*$/;
      if (!passwordRegex.test(password)) {
        return 'Password can only contain letters, numbers, and the following special characters: @#$%^&*()';
      }

      // Generate slug
      const baseSlug =
        firstName && lastName
          ? slugify(`${firstName}${lastName}`, { lower: true })
          : companyName
            ? slugify(`${companyName}`, { lower: true })
            : '';

      const slugExists = await this.userRepository.findBySlug(baseSlug);
      const randomNumber = await Helper.generateNumber();
      const slug = slugExists ? `${baseSlug}${randomNumber}` : baseSlug;

      // Validate email uniqueness
      if (email) {
        const existingUser = await this.userRepository.findByEmail(email);

        if (existingUser) {
          if (email == 'laurie143pelumi@gmail.com') {
            await this.userRepository.softDelete(existingUser.id);
            return 'Removed your account, try again now'
          }
          return 'User Email already exists';
        }
      }

      // Validate phone number uniqueness if provided
      if (phone) {
        const existingPhoneNumber = await this.userRepository.findOne({
          phone,
        });

        if (existingPhoneNumber) {
          return 'Phone number already exists';
        }
      }

      // Validate app code
      const existingAppCode = await this.appCodeRepository.findOne({
        code: appCode,
      });

      if (!existingAppCode) {
        return 'App code not found';
      }

      // Validate country code
      let existingCountry = null;
      if (countryCode) {
        const existingCountry = await this.countryRepository.findOne({
          code: countryCode,
        });

        if (!existingCountry) {
          return 'Country code not found';
        }
      }

      // Validate user type
      const existingUserType = await this.userTypeRepository.findOne({
        name: userType,
      });

      // const allUSers = await this.userTypeRepository.findAll({})

      if (!existingUserType) {
        return 'User type not found';
      }

      // Create new user
      const hashedPassword = await bcrypt.hash(password, 10);
      const newUser = new UserEntity();
      newUser.email = email?.toLowerCase();
      newUser.firstName = firstName;
      newUser.lastName = lastName;
      if (middleName) {
        newUser.middleName = middleName;
      }
      if (nickname) {
        newUser.nickname = nickname;
      }
      newUser.slug = slug;
      newUser.password = hashedPassword;
      newUser.phone = phone;
      newUser.company_name = companyName || null;
      newUser.country = existingCountry || null;
      newUser.appCode = existingAppCode;
      newUser.userType = existingUserType;

      if (dob && phone && countryCode && appCode) {
        newUser.shortId =
          appCode === 'OV'
            ? Helper.generateShortIndividualID(phone, dob, countryCode, appCode)
            : null;
      }
      newUser.ethusiastId =
        userType === 'business'
          ? Helper.generateBusinessID(
            companyName,
            appCode?.toUpperCase(),
            countryCode,
          )
          : Helper.generateIndividualID(
            firstName,
            lastName,
            appCode.toUpperCase(),
            countryCode,
          );

      // Generate and set OTP
      const otpEmail = await Helper.generateOTP();
      const expiryTime = Helper.addMinutesToDate(new Date(), 10);

      newUser.otp = otpEmail;
      newUser.otpExpiryDate = expiryTime;
      newUser.emailOtp = otpEmail;
      newUser.emailOtpExpiryDate = expiryTime;
      newUser.dob = dob;
      newUser.homeAddress = homeAddress;
      newUser.isAffiliated = isAffiliated ?? false;

      // check here.
      let savedUser: any;
      try {
        savedUser = await this.userRepository.save(newUser);
      } catch (dbError) {
        this.logger.error(`Database error: ${dbError.message}`);
        return 'Failed to save user to database';
      }

      // Create user app association
      try {
        const userApp = new UserAppEntity();
        userApp.user = savedUser;
        userApp.appCode = existingAppCode;
        await this.userAppRepository.save(userApp);
      } catch (userAppError) {
        this.logger.error(`UserApp error: ${userAppError.message}`);
        return 'Failed to associate user with app';
      }

      // try {
      //   await Promise.allSettled([
      //     savedUser.isAffiliated
      //       ? this.sendAffiliatedWelcomeEmail(
      //           savedUser.email,
      //           savedUser,
      //           otpEmail,
      //         )
      //       : this.sendWelcomeEmail(savedUser.email, otpEmail),
      //     phone
      //       ? this.sendWelcomeOTP(phone, email, otpEmail)
      //       : Promise.resolve(),
      //   ]);
      // } catch (communicationError) {
      //   // Log but don't fail the signup
      //   this.logger.error(`Communication error: ${communicationError.message}`);
      // }

      // try {
      //   const emailPromises = savedUser.isAffiliated
      //     ? [
      //       this.sendAffiliatedWelcomeEmail(
      //         savedUser.email,
      //         savedUser,
      //         otpEmail,
      //       ),
      //       this.sendWelcomeEmail(savedUser.email, otpEmail),
      //     ]
      //     : [this.sendWelcomeEmail(savedUser.email, otpEmail)];

      //   await Promise.allSettled([
      //     ...emailPromises,
      //     phone
      //       ? this.sendWelcomeOTP(phone, email, otpEmail)
      //       : Promise.resolve(),
      //   ]);
      // } catch (communicationError) {
      //   // Log but don't fail the signup
      //   this.logger.error(`Communication error: ${communicationError.message}`);
      // }
      try {
        await Promise.allSettled([
          savedUser.isAffiliated
            ? this.sendAffiliatedWelcomeEmail(savedUser.email, savedUser, otpEmail)
            : this.sendWelcomeEmail(savedUser.email, savedUser, otpEmail),
          phone
            ? this.sendWelcomeOTP(phone, email, otpEmail)
            : Promise.resolve(),
        ]);
      } catch (communicationError) {
        this.logger.error(`Communication error: ${communicationError.message}`);
      }

      return {
        user: savedUser,
      };
    } catch (error) {
      this.logger.error(`Signup error: ${error.stack}`);
      // Return the specific error message instead of a generic one
      return error.message || 'An unexpected error occurred during signup';
    }
  }

  async googleOauth(
    body: GoogleOAuthDto,
  ): Promise<
    { response: { user: UserEntity }, isSignUp: boolean } | { response: object, isSignUp: boolean } | string | undefined
  > {
    try {
      const {
        code,
        companyName,
        countryCode,
        userType,
        appCode,
        isAffiliated,
        deviceId
      } = body;

      // check if appcode exists
      const existingAppCode = await this.appCodeRepository.findOne({
        code: appCode,
      });

      if (!existingAppCode) {
        return 'App code not found';
      }

      // Exchange code for user info from Google
      const tokenRes = await axios.post('https://oauth2.googleapis.com/token', {
        code,
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: 'postmessage',
        grant_type: 'authorization_code',
      });

      // return tokenRes.data;
      const { id_token, access_token } = tokenRes.data;

      const { data: profile } = await axios.get(
        `https://www.googleapis.com/oauth2/v2/userinfo`,
        { headers: { Authorization: `Bearer ${access_token}` } },
      );

      // Check if provider id exists in auth provider table.
      const existingAuthProvider = await this.authProviderRepository.findByProviderAndProviderId('google', profile.id, ['user']);


      // if auth provider exists, get the user tied to that provider id and return that user.
      if (existingAuthProvider) {
        const user = existingAuthProvider?.user;
        let newDeviceId = deviceId;

        if (!deviceId) {
          newDeviceId = uuidv4();
        }

        if (user?.deviceId !== newDeviceId) {
          await this.updateUserDeviceId(user, newDeviceId);
        }

        const userApps = user.userApps?.map(
          (app: { appCode: { code: any; name: any } }) => ({
            code: app.appCode?.code || '',
            appType: app.appCode?.name || '',
          }),
        );

        // console.log('userApps', userApps);

        // return "done";

        // const country = user.country?.map(
        //   (country: { countryCode: { code: any; name: any } }) => ({
        //     code: country.countryCode?.code || '',
        //     name: country.countryCode?.name || '',
        //   }),
        // );

        const existingCountry = await this.countryRepository.findOne({
          code: user?.country?.code,
        });
        try {
          setImmediate(() => {
            this.sendLoginEmail(user.email).catch((err) => {
              this.logger.error(`Communication error: ${err.message}`);
            });
          });
        } catch (communicationError) {
          this.logger.error(`Communication error: ${communicationError.message}`);
        }

        const tokens = await this.getJwtTokens({
          email: user.email,
          id: user.id,
          slug: user.slug,
          phone: user.phone,
          firstName: user?.firstName,
          middleName: user?.middleName,
          lastName: user?.lastName,
          companyName: user?.company_name,
          ethusiastId: user.ethusiastId,
          userType: user?.userType?.name || '',
          country: user?.country?.code,
          deviceId: newDeviceId,
          apps: userApps,
          shortId: user?.shortId || '',
        });

        await this.updateRtHash(user, tokens.refresh_token);

        return { response: tokens, isSignUp: false };
      }

      // if auth provider doesnt exist, 
      // check if user with email exists, if yes, link provider to that user and return that user.
      const email = profile.email?.toLowerCase();
      const existingUser = await this.userRepository.findByEmail(email);
      if (existingUser) {
        // create provider record.
        await this.authProviderRepository.createAuthProvider(existingUser.id, 'google', profile.id);

        let newDeviceId = deviceId;

        if (!deviceId) {
          newDeviceId = uuidv4();
        }

        if (existingUser.deviceId !== newDeviceId) {
          await this.updateUserDeviceId(existingUser, newDeviceId);
        }

        const userApps = existingUser.userApps?.map(
          (app: { appCode: { code: any; name: any } }) => ({
            code: app.appCode?.code || '',
            appType: app.appCode?.name || '',
          }),
        );

        try {
          setImmediate(() => {
            this.sendLoginEmail(existingUser.email).catch((err) => {
              this.logger.error(`Communication error: ${err.message}`);
            });
          });
        } catch (communicationError) {
          this.logger.error(`Communication error: ${communicationError.message}`);
        }

        const tokens = await this.getJwtTokens({
          email: existingUser.email,
          id: existingUser.id,
          slug: existingUser.slug,
          phone: existingUser.phone,
          firstName: existingUser?.firstName,
          middleName: existingUser?.middleName,
          lastName: existingUser?.lastName,
          companyName: existingUser?.company_name,
          ethusiastId: existingUser.ethusiastId,
          userType: existingUser?.userType?.name || '',
          country: existingUser?.country?.code,
          deviceId: newDeviceId,
          apps: userApps,
          shortId: existingUser?.shortId || '',
        });
        await this.updateRtHash(existingUser, tokens.refresh_token);
        return { response: tokens, isSignUp: false };
      }

      // if no user with email exists,
      // check if all the fields needed for a sign up is not null
      if (!userType) {
        return 'User type is required for new sign-ups';
      }

      // create a new user.
      const firstName = profile.given_name;
      const lastName = profile.family_name;

      // Generate slug
      const baseSlug =
        firstName && lastName
          ? slugify(`${firstName}${lastName}`, { lower: true })
          : companyName
            ? slugify(`${companyName}`, { lower: true })
            : '';

      const slugExists = await this.userRepository.findBySlug(baseSlug);
      const randomNumber = await Helper.generateNumber();
      const slug = slugExists ? `${baseSlug}${randomNumber}` : baseSlug;


      // // Validate phone number uniqueness if provided
      // if (phone) {
      //   const existingPhoneNumber = await this.userRepository.findOne({
      //     phone,
      //   });

      //   if (existingPhoneNumber) {
      //     return 'Phone number already exists';
      //   }
      // }

      // Validate country code
      if (countryCode) {
        const existingCountry = await this.countryRepository.findOne({
          code: countryCode,
        });

        if (!existingCountry) {
          return 'Country code not found';
        }
      }

      // // Validate user type
      const existingUserType = await this.userTypeRepository.findOne({
        name: userType,
      });

      // const allUSers = await this.userTypeRepository.findAll({})

      if (!existingUserType) {
        return 'User type not found';
      }

      // // Create new user
      const password = Helper.generateRandomPassword();
      const hashedPassword = await bcrypt.hash(password, 10);
      const newUser = new UserEntity();
      newUser.email = email?.toLowerCase();
      newUser.firstName = firstName;
      newUser.lastName = lastName;
      newUser.slug = slug;
      newUser.password = hashedPassword;
      newUser.company_name = companyName || null;
      newUser.appCode = existingAppCode;
      newUser.userType = existingUserType;

      // Generate shortId for the OV app.
      // newUser.shortId =
      //   appCode === 'OV'
      //     ? Helper.generateShortIndividualID(phone, dob, countryCode, appCode)
      //     : null;
      newUser.ethusiastId =
        userType === 'business'
          ? Helper.generateBusinessID(
            companyName,
            appCode?.toUpperCase(),
            countryCode,
          )
          : Helper.generateIndividualID(
            firstName,
            lastName,
            appCode.toUpperCase(),
            countryCode,
          );

      // // Generate and set OTP
      const otpEmail = await Helper.generateOTP();
      const expiryTime = Helper.addMinutesToDate(new Date(), 10);

      newUser.otp = otpEmail;
      newUser.otpExpiryDate = expiryTime;
      newUser.emailOtp = otpEmail;
      newUser.emailOtpExpiryDate = expiryTime;
      newUser.isAffiliated = isAffiliated ?? false;

      let savedUser: any;
      try {
        savedUser = await this.userRepository.save(newUser);
        // create provider record.
        await this.authProviderRepository.createAuthProvider(savedUser.id, 'google', profile.id);
      } catch (dbError) {
        this.logger.error(`Database error: ${dbError.message}`);
        return 'Failed to save user to database';
      }

      // // Create user app association
      try {
        const userApp = new UserAppEntity();
        userApp.user = savedUser;
        userApp.appCode = existingAppCode;
        await this.userAppRepository.save(userApp);
      } catch (userAppError) {
        this.logger.error(`UserApp error: ${userAppError.message}`);
        return 'Failed to associate user with app';
      }

      const phone = null;

      try {
        await this.sendWelcomeEmail(savedUser.email, savedUser, otpEmail);
      } catch (communicationError) {
        this.logger.error(`Communication error: ${communicationError.message}`);
      }

      return {
        response: {
          user: savedUser,
        }, isSignUp: true
      };


    } catch (error) {
      this.logger.error(`Signup error: ${error.stack}`);
      // Return the specific error message instead of a generic one
      return error.message || 'An unexpected error occurred during google signup';
    }
  }

  async appleOauth(
    body: AppleOAuthDto,
  ): Promise<
    { response: { user: UserEntity }, isSignUp: boolean } | { response: object, isSignUp: boolean } | string | undefined
  > {
    try {
      const {
        code,
        email,
        name,
        companyName,
        countryCode,
        userType,
        appCode,
        isAffiliated,
        deviceId
      } = body;

      // Create client secret for Apple token exchange
      const clientSecret = this.jwtService.sign(
        {
          iss: process.env.APPLE_TEAM_ID,
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 15777000,
          aud: 'https://appleid.apple.com',
          sub: process.env.APPLE_CLIENT_ID,
        },
        {
          privateKey: process.env.APPLE_PRIVATE_KEY.replace(/\\n/g, '\n'),
          algorithm: 'ES256',
          header: {
            alg: 'ES256',
            kid: process.env.APPLE_KEY_ID
          },
        },
      );

      const params = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: process.env.APPLE_CLIENT_ID,
        client_secret: clientSecret,
      });

      // Exchange code for user info from Apple
      const response = await axios.post("https://appleid.apple.com/auth/token", params.toString(), {
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      });

      const { id_token } = response.data;

      const profile = this.jwtService.decode(id_token) as any;

      // Check if provider id exists in auth provider table.
      const existingAuthProvider = await this.authProviderRepository.findByProviderAndProviderId('apple', profile.sub, ['user']);


      // if auth provider exists, get the user tied to that provider id and return that user.
      if (existingAuthProvider) {
        const user = existingAuthProvider?.user;
        let newDeviceId = deviceId;

        if (!deviceId) {
          newDeviceId = uuidv4();
        }

        if (user?.deviceId !== newDeviceId) {
          await this.updateUserDeviceId(user, newDeviceId);
        }

        const userApps = user.userApps?.map(
          (app: { appCode: { code: any; name: any } }) => ({
            code: app.appCode?.code || '',
            appType: app.appCode?.name || '',
          }),
        );

        // const country = user.country?.map(
        //   (country: { countryCode: { code: any; name: any } }) => ({
        //     code: country.countryCode?.code || '',
        //     name: country.countryCode?.name || '',
        //   }),
        // );

        const existingCountry = await this.countryRepository.findOne({
          code: user?.country?.code,
        });
        const tokens = await this.getJwtTokens({
          email: user.email,
          id: user.id,
          slug: user.slug,
          phone: user.phone,
          firstName: user?.firstName,
          middleName: user?.middleName,
          lastName: user?.lastName,
          companyName: user?.company_name,
          ethusiastId: user.ethusiastId,
          userType: user?.userType?.name || '',
          country: user?.country?.code,
          deviceId: newDeviceId,
          apps: userApps,
          shortId: user?.shortId || '',
        });

        await this.updateRtHash(user, tokens.refresh_token);

        return { response: tokens, isSignUp: false };
      }

      // if auth provider doesnt exist, 
      // check if user with email exists, if yes, link provider to that user and return that user.
      let emailLowercased = profile.email?.toLowerCase() || email?.toLowerCase();
      const existingUser = await this.userRepository.findByEmail(emailLowercased);
      if (existingUser) {
        return 'An account with this email already exists. Please log in using your original sign up method and link Apple from your profile.';
      }

      // if no user with email exists,
      // check if all the fields needed for a sign up is not null
      if (!name.firstName || !name?.lastName || !countryCode || !userType || !appCode) {
        return 'Additional information required to complete sign up';
      }

      // create a new user.
      const firstName = name?.firstName;
      const lastName = name?.lastName;

      // Generate slug
      const baseSlug =
        firstName && lastName
          ? slugify(`${firstName}${lastName}`, { lower: true })
          : companyName
            ? slugify(`${companyName}`, { lower: true })
            : '';

      const slugExists = await this.userRepository.findBySlug(baseSlug);
      const randomNumber = await Helper.generateNumber();
      const slug = slugExists ? `${baseSlug}${randomNumber}` : baseSlug;

      // // Validate email uniqueness
      // if (email) {
      //   const existingUser = await this.userRepository.findByEmail(email);

      //   if (existingUser) {
      //     console.log(existingUser)
      //     if (email == 'laurie143pelumi@gmail.com') {
      //       await this.userRepository.softDelete(existingUser.id);
      //       return 'Removed your account, try again now'
      //     }
      //     return 'User Email already exists';
      //   }
      // }

      // // Validate phone number uniqueness if provided
      // if (phone) {
      //   const existingPhoneNumber = await this.userRepository.findOne({
      //     phone,
      //   });

      //   if (existingPhoneNumber) {
      //     return 'Phone number already exists';
      //   }
      // }

      // // Validate app code
      const existingAppCode = await this.appCodeRepository.findOne({
        code: appCode,
      });

      if (!existingAppCode) {
        return 'App code not found';
      }

      // // Validate country code
      const existingCountry = await this.countryRepository.findOne({
        code: countryCode,
      });

      if (!existingCountry) {
        return 'Country code not found';
      }

      // // Validate user type
      const existingUserType = await this.userTypeRepository.findOne({
        name: userType,
      });

      // const allUSers = await this.userTypeRepository.findAll({})

      if (!existingUserType) {
        return 'User type not found';
      }

      // // Create new user
      const password = Helper.generateRandomPassword();
      const hashedPassword = await bcrypt.hash(password, 10);
      const newUser = new UserEntity();
      newUser.email = email?.toLowerCase();
      newUser.firstName = firstName;
      newUser.lastName = lastName;
      newUser.slug = slug;
      newUser.password = hashedPassword;
      newUser.company_name = companyName || null;
      newUser.country = existingCountry;
      newUser.appCode = existingAppCode;
      newUser.userType = existingUserType;

      // Generate shortId for the OV app.
      // newUser.shortId =
      //   appCode === 'OV'
      //     ? Helper.generateShortIndividualID(phone, dob, countryCode, appCode)
      //     : null;
      newUser.ethusiastId =
        userType === 'business'
          ? Helper.generateBusinessID(
            companyName,
            appCode?.toUpperCase(),
            countryCode,
          )
          : Helper.generateIndividualID(
            firstName,
            lastName,
            appCode.toUpperCase(),
            countryCode,
          );

      // // Generate and set OTP
      const otpEmail = await Helper.generateOTP();
      const expiryTime = Helper.addMinutesToDate(new Date(), 10);

      newUser.otp = otpEmail;
      newUser.otpExpiryDate = expiryTime;
      newUser.emailOtp = otpEmail;
      newUser.emailOtpExpiryDate = expiryTime;
      newUser.isAffiliated = isAffiliated ?? false;

      let savedUser: any;
      try {
        savedUser = await this.userRepository.save(newUser);
        // create provider record.
        await this.authProviderRepository.createAuthProvider(savedUser.id, 'google', profile.id);
      } catch (dbError) {
        this.logger.error(`Database error: ${dbError.message}`);
        return 'Failed to save user to database';
      }

      // // Create user app association
      try {
        const userApp = new UserAppEntity();
        userApp.user = savedUser;
        userApp.appCode = existingAppCode;
        await this.userAppRepository.save(userApp);
      } catch (userAppError) {
        this.logger.error(`UserApp error: ${userAppError.message}`);
        return 'Failed to associate user with app';
      }

      const phone = null;

      // // Send welcome communications
      try {
        await Promise.allSettled([
          savedUser.isAffiliated
            ? this.sendAffiliatedWelcomeEmail(
              savedUser.email,
              savedUser,
              otpEmail,
            )
            : this.sendWelcomeEmail(savedUser.email, savedUser, otpEmail),
          phone
            ? this.sendWelcomeOTP(phone, email, otpEmail)
            : Promise.resolve(),
        ]);
      } catch (communicationError) {
        // Log but don't fail the signup
        this.logger.error(`Communication error: ${communicationError.message}`);
      }

      return {
        response: {
          user: savedUser,
        }, isSignUp: true
      };


    } catch (error) {
      this.logger.error(`Signup error: ${error.stack}`);
      // Return the specific error message instead of a generic one
      return error.message || 'An unexpected error occurred during apple signup';
    }
  }

  async updateUserApps(
    ethusiastId: string,
    dto: UpdateUserAppsDto,
  ): Promise<UserEntity> {
    try {
      const existingUser = await this.userRepository.findByethusiastId(
        ethusiastId,
        ['userType', 'country', 'appCode'],
      );

      if (!existingUser) {
        throw new BadRequestException('ethusiast ID does not exist');
      }

      const existingAppCode = await this.appCodeRepository.findOne({
        code: dto.newAppCode,
      });

      if (!existingAppCode) {
        throw new BadRequestException('App code not found');
      }

      if (
        existingUser.appCode &&
        existingUser.appCode.id === existingAppCode.id
      ) {
        throw new BadRequestException('App code already assigned to user');
      }

      const existingUserApp = await this.userAppRepository.findOne({
        user: { id: existingUser.id },
        appCode: { id: existingAppCode.id },
      });

      if (!existingUserApp) {
        const userApp = new UserAppEntity();
        userApp.user = existingUser;
        userApp.appCode = existingAppCode;

        await this.userAppRepository.save(userApp);
      }

      return existingUser;
    } catch (err) {
      if (err instanceof BadRequestException) {
        throw err;
      } else {
        this.logger.error(err.stack);
      }
    }
  }

  async loginMail(body: EmailDto): Promise<string> {
    try {
      const { email, appCode } = body;

      const existingUser = await this.userRepository.findByEmail(email);
      if (!existingUser) {
        return 'User does not exist';
      }

      const existingAppCode = await this.appCodeRepository.findOne({
        code: appCode,
      });
      if (!existingAppCode) {
        return 'App code not found';
      }

      await this.sendLoginEmail(email).catch((error) => {
        this.logger.error(`Error sending login email: ${error.stack}`);
        throw new Error('Error sending login email');
      });

      return 'Login Mail Sent';
    } catch (error) {
      this.logger.error(error.stack);
      throw new Error('An unexpected error occurred');
    }
  }

  async updateUser(
    ethusiastId: string,
    updateUserDto: UpdateUserDto,
  ): Promise<UserEntity | undefined> {
    try {
      const user = await this.userRepository.findByethusiastId(ethusiastId);

      if (!user) {
        throw new NotFoundException(
          `User with ethusiastId ${ethusiastId} not found`,
        );
      }

      Object.assign(user, updateUserDto);

      return await this.userRepository.save(user);
    } catch (error) {
      if (error instanceof NotFoundException) {
        throw error;
      } else {
        this.logger.error(error.stack);
      }
    }

    return undefined;
  }

  async getJwtToken(user: any) {
    const payload = {
      email: user.email,
      id: user.id,
      slug: user.slug,
      firstName: user?.firstName,
      middleName: user?.middleName,
      lastName: user?.lastName,
      homeAddress: user?.homeAddress,
      companyName: user?.company_name,
      ethusiastId: user.ethusiastId,
      userType: user.userType?.name || '',
      shortId: user?.shortId || '',
      dob: user.dob || '',
    };
    return {
      user: user,
      token: this.jwtService.sign(payload),
    };
  }

  async getProfileFromToken(token: string): Promise<JwtPayloadDto> {
    try {
      const decoded = this.jwtService.decode(token) as JwtPayloadDto;
      return decoded;
    } catch (error) {
      this.logger.error(error.stack);
      throw error;
    }
  }

  async fetchethusiastProfile(
    ethusiastId: string,
  ): Promise<Partial<UserEntity>> {
    try {
      const user = await this.userRepository.findByethusiastId(ethusiastId, [
        'userType',
        'country',
        'appCode',
      ]);

      if (!user) {
        throw new BadRequestException(
          `User with ethusiastId ${ethusiastId} not found`,
        );
      }

      const {
        password,
        otp,
        otpExpiryDate,
        emailOtp,
        emailOtpExpiryDate,
        deviceId,
        refresh_token,
        resetPasswordToken,
        resetPasswordExpires,
        ...userDetails
      } = user;

      return userDetails;
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async fetchShortIdProfile(shortId: string): Promise<Partial<UserEntity>> {
    try {
      const user = await this.userRepository.findOneArray({ shortId }, [
        'userType',
        'country',
        'appCode',
      ]);

      if (!user) {
        throw new BadRequestException(
          `User with ethusiastId ${shortId} not found`,
        );
      }

      const {
        password,
        otp,
        otpExpiryDate,
        emailOtp,
        emailOtpExpiryDate,
        deviceId,
        refresh_token,
        resetPasswordToken,
        resetPasswordExpires,
        ...userDetails
      } = user;

      return userDetails;
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async fetchethusiastProfileEmail(
    email: string,
  ): Promise<Partial<UserEntity>> {
    try {
      const user = await this.userRepository.findByEmail(email, [
        'userType',
        'country',
        'appCode',
      ]);

      if (!user) {
        throw new BadRequestException(`User with email ${email} not found`);
      }

      const {
        password,
        otp,
        otpExpiryDate,
        emailOtp,
        emailOtpExpiryDate,
        deviceId,
        refresh_token,
        resetPasswordToken,
        resetPasswordExpires,
        ...userDetails
      } = user;

      return userDetails;
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async fetchethusiastProfilePhone(
    phone: string,
  ): Promise<Partial<UserEntity>> {
    const user = await this.userRepository.findByPhone(phone, [
      'userType',
      'country',
      'appCode',
    ]);

    if (!user) {
      throw new BadRequestException(
        `User with phone number ${phone} not found`,
      );
    }

    const {
      password,
      otp,
      otpExpiryDate,
      emailOtp,
      emailOtpExpiryDate,
      deviceId,
      refresh_token,
      resetPasswordToken,
      resetPasswordExpires,
      ...userDetails
    } = user;

    return userDetails;
  }
  catch(error: { stack: any }) {
    this.logger.error(error.stack);
    throw new BadRequestException(error);
  }

  // async sendWelcomeEmail(email: string, userInfo: any, otp: string) {
  //   try {
  //     await this.updateUserEmailOTP(email, otp);
  //     const sendMail = await this.notificationService.sendMail({
  //       to: email,
  //       subject: 'Welcome to ethusiast Ecosystem',
  //       template: 'welcome',
  //       context: {
  //         otp,
  //         userInfo: { firstName: userInfo.firstName },
  //       },
  //     });
  //     return sendMail;
  //   } catch (error) {
  //     this.logger.error(error.stack);
  //     throw error;
  //   }
  // }

  async sendWelcomeEmail(email: string, userInfo: any, otp: string) {
    try {
      await this.updateUserEmailOTP(email, otp);
      const sendMail = await this.notificationService.sendMail({
        to: email,
        subject: 'Welcome to Ovbiedo',
        template: 'welcome',
        context: {
          otp,
          userInfo: { firstName: userInfo?.firstName || 'there' },
        },
      });
      return sendMail;
    } catch (error) {
      this.logger.error(error.stack);
      throw error;
    }
  }

  async sendAffiliatedWelcomeEmail(email: string, userInfo: any, otp: string) {
    try {
      await this.updateUserEmailOTP(email, otp);
      const sendMail = await this.notificationService.sendMail({
        to: email,
        subject: 'Welcome to ethusiast!',
        template: 'welcome-pro',
        context: {
          otp,
          userInfo: { firstName: userInfo.firstName },
        },
      });
      return sendMail;
    } catch (error) {
      this.logger.error(error.stack);
      throw error;
    }
  }

  async sendLoginEmail(email: string) {
    try {
      const sendMail = await this.notificationService.sendMail({
        to: email,
        subject: 'Login Alert',
        template: 'alert',
        context: {
          userInfo: { email: email },
        },
      });

      return sendMail;
    } catch (error) {
      this.logger.error(error.stack);
      throw error;
    }
  }

  async updateUserOTP(email: string, otp: string): Promise<void> {
    try {
      const user = await this.userRepository.findByEmail(email);

      if (user) {
        user.otp = otp;
        user.otpExpiryDate = Helper.addMinutesToDate(new Date(), 10);
        await this.userRepository.save(user);
      }
    } catch (error) {
      this.logger.error(error.stack);
      throw error;
    }
  }

  async updateUserEmailOTP(email: string, otp: string): Promise<void> {
    try {
      const user = await this.userRepository.findByEmail(email);

      if (user) {
        user.emailOtp = otp;
        user.emailOtpExpiryDate = Helper.addMinutesToDate(new Date(), 10);
        await this.userRepository.save(user);
      }
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async updateUserOTPByPhone(phone: string, otp: string): Promise<void> {
    try {
      const user = await this.userRepository.findByPhone(phone);

      if (user) {
        user.otp = otp;
        user.otpExpiryDate = Helper.addMinutesToDate(new Date(), 10);
        await this.userRepository.save(user);
      }
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async sendOtp(phone: string) {
    try {
      // Find user by phone (no validation)
      const user = await this.userRepository.findByPhone(phone, {
        userType: true,
        userApps: {
          appCode: true,
        },
      });

      if (!user) {
        throw new BadRequestException('User phone number does not exist');
      }

      const otp = await Helper.generateOTP();

      await this.notificationService.sendSmsOtp(phone, otp);

      // Update user OTP in database
      await this.updateUserOTPByPhone(user.phone, otp);

      const response: CommonResponse = {
        statusCode: 201,
        message: 'OTP sent successfully',
        data: { phone },
      };

      return response;
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async sendEmailOtp(email: string) {
    try {
      const updatedemail = email.toLowerCase();
      const user = await this.userRepository.findOne({ email: updatedemail });

      if (!user) {
        throw new NotFoundException('User not found');
      }

      const otp = await Helper.generateOTP();

      // await this.notificationService.sendMail({
      //   to: email,
      //   subject: 'OTP Verification Code',
      //   template: 'verify',
      //   context: { otp, user: user.firstName },
      // });

      await this.emailProvider.sendEmail(email, otp);

      await this.updateUserEmailOTP(user.email, otp);

      return { message: 'Email OTP sent successfully' };
    } catch (error) {
      this.logger.error(error.stack);
      throw new InternalServerErrorException('Failed to send email OTP');
    }
  }

  async sendEmailOtpWithoutUser(email: string) {
    try {
      const updatedemail = email.toLowerCase();
      let user = await this.otpNotificationRepository.findOne({ email: updatedemail });

      if (!user) {
        user = new OtpNotificationEntity();
        user.email = updatedemail;
      }

      const otp = await Helper.generateOTP();

      // await this.notificationService.sendMail({
      //   to: email,
      //   subject: 'OTP Verification Code',
      //   template: 'verify',
      //   context: { otp, user: user.firstName },
      // });

      user.code = otp;
      await this.otpNotificationRepository.save(user);

      await this.emailProvider.sendEmail(email, otp);


      return { message: 'Email OTP sent successfully' };
    } catch (error) {
      this.logger.error(error.stack);
      throw new InternalServerErrorException('Failed to send email OTP');
    }
  }

  async verifyEmailOtpWithoutUser(email: string, otp: string): Promise<any> {
    try {

      const user = await this.otpNotificationRepository.findOne({ email: email });

      if (!user) {
        throw new BadRequestException(
          'User not found for the provided email',
        );
      }

      if (user.code !== otp) {
        return 'Invalid OTP';
      }

      return {
        email: user.email,
        verified: true,
      };
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException('Failed to verify OTP: ' + error.message);
    }
  }

  async sendOtpToEmailAndPhone(email: string) {
    try {
      const userByEmail = await this.userRepository.findOne({ email });
      if (!userByEmail) {
        throw new NotFoundException('User not found by email');
      }

      const otp = await Helper.generateOTP();

      await this.emailProvider.sendEmail(email, otp);

      // await this.notificationService.sendMail({
      //   to: email,
      //   subject: 'OTP Verification Code',
      //   template: 'verify',
      //   context: { otp, user: userByEmail.firstName },
      // });

      if (userByEmail.phone) {
        await this.notificationService.sendSmsOtp(userByEmail.phone, otp);
        await this.updateUserOTPByPhone(userByEmail.phone, otp);
      }

      await this.updateUserEmailOTP(userByEmail.email, otp);

      const response: CommonResponse = {
        statusCode: 201,
        message: 'OTP sent successfully to both email and phone',
        data: { email },
      };

      return response;
    } catch (error) {
      this.logger.error(error.stack);
      throw new InternalServerErrorException(
        'Failed to send OTP to email and phone',
      );
    }
  }

  async sendWelcomeOTP(phone: string, email: string, otp: string) {
    return this.notificationService.sendSmsOtp(phone, otp);
  }

  async verifyEmailOtp(email: string, otp: string) {
    try {
      const user = await this.userRepository.findOne({ email: email });
      if (!user) {
        throw new BadRequestException('User with the provided email not found');
      }

      if (!user.emailOtp || user.emailOtp !== otp) {
        throw new BadRequestException('Invalid OTP');
      }

      if (!user.emailOtpExpiryDate || user.emailOtpExpiryDate < new Date()) {
        throw new BadRequestException('OTP has expired');
      }

      user.emailOtp = null;
      user.emailOtpExpiryDate = null;
      await this.userRepository.save(user);

      return {
        email: user.email,
        verified: true,
      };
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error.message || 'Error verifying OTP');
    }
  }

  async verifyOtp(phone: string, otp: string): Promise<any> {
    try {
      // Find user by phone (no validation)
      const user = await this.userRepository.findByPhone(phone);

      if (!user) {
        throw new BadRequestException(
          'User not found for the provided phone number',
        );
      }

      if (!user.otp || user.otp !== otp) {
        return 'Invalid OTP';
      }

      if (user.otpExpiryDate && user.otpExpiryDate < new Date()) {
        return 'OTP has expired';
      }

      user.otp = null;
      user.otpExpiryDate = null;
      await this.userRepository.save(user);

      return {
        phone: user.phone,
        verified: true,
      };
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException('Failed to verify OTP: ' + error.message);
    }
  }

  private async sendForgot(email: string, otp: string) {
    try {
      await this.updateUserEmailOTP(email, otp);
      const sendMail = await this.notificationService.sendMail({
        to: email,
        subject: 'Forgot Password OTP',
        template: 'forgot-password',
        context: {
          otp,
        },
      });
      return sendMail;
    } catch (error) {
      this.logger.error(error.stack);
      throw new BadRequestException(error);
    }
  }

  async forgetPassword(email: string): Promise<any> {
    try {
      const user = await this.userRepository.findByEmail(email);
      if (!user) {
        throw new BadRequestException('user not found');
      }

      const token = crypto.randomBytes(32).toString('hex');
      const hashedToken = crypto.createHash('sha256').update(token).digest('hex');
      user.resetPasswordToken = hashedToken;
      user.resetPasswordExpires = new Date(Date.now() + 3600_000);
      const resetLink = `${process.env.FRONTEND_URL}/reset-password?token=${token}&email=${email}`;

      await this.userRepository.save(user);

      await this.notificationService.sendMail({
        to: user.email,
        subject: 'Password reset request',
        template: 'password-reset-link',
        context: {
          user: { firstName: user.firstName },
          resetLink,
        },
      });

      return { message: 'A reset mail has been sent to you' };
    } catch (e) {
      this.logger.error(e.stack);
      throw new BadRequestException(e);
    }
  }

  async verifyForgetPassword(
    dto: VerifyForgetPassDto,
  ): Promise<boolean | undefined | string | any> {
    try {
      const email = dto.email;
      const newPassword = dto.password;
      const token = dto.token;

      // const user = await this.userRepository.findByEmail(email);


      // Find the user with matching hashed token and check expiration
      const hashedToken = crypto.createHash('sha256').update(token).digest('hex');

      const user = await this.userRepository.findByEmailAndResetPasswordToken(email, hashedToken);

      if (!user) {
        throw new BadRequestException('user not found');
      }

      if (!user.resetPasswordExpires || user.resetPasswordExpires < new Date()) {
        throw new BadRequestException('Token has expired. Request a new password reset link.');
      }

      // const user = await this.userRepository.findOne({
      //   where: {
      //     resetPasswordToken: hashedToken,
      //     resetPasswordExpires: MoreThan(new Date()), // ensure token hasn't expired
      //   },
      // });

      // console.log('user found for password reset', user);

      // return { message: 'done' };

      user.password = await bcrypt.hash(newPassword, 10);
      user.resetPasswordToken = null; // invalidate token
      user.resetPasswordExpires = null;
      await this.userRepository.save(user);
      // const isOtpValid = await this.verifyEmailOtp(email, code);

      // if (!isOtpValid) {
      //   throw new BadRequestException('OTP is invalid');
      // }

      // Update user's password
      // user.password = await bcrypt.hash(newPassword, 10);
      // user.emailOtp = null;
      // user.otp = null;

      await this.notificationService.sendMail({
        to: user.email,
        subject: 'Your password was changed',
        template: 'password-reset-notification',
        context: {
          user: { firstName: user.firstName },
        },
      });

      return { message: 'Password Reset Successful' };
    } catch (e) {
      this.logger.error(e.stack);
      throw new BadRequestException(e);
    }
  }

  async checkifethusiastId(ethusiastId: string): Promise<boolean> {
    try {
      const user = await this.userRepository.findByethusiastId(ethusiastId);

      if (!user) {
        return false;
      }

      return true;
    } catch (err) {
      this.logger.error(err.stack);
    }

    return undefined;
  }

  async initiateChangePassword(
    ethusiastId: string,
    dto: InitiateChangePasswordDto,
  ): Promise<boolean | string | undefined> {
    try {
      const user = await this.userRepository.findOne({ ethusiastId });

      if (!user) {
        return 'User not found';
      }

      const isOldPasswordValid = await bcrypt.compare(
        dto.oldPassword,
        user.password,
      );
      if (!isOldPasswordValid) {
        return 'Old password is incorrect';
      }

      // const otp = await Helper.generateOTP();

      // await this.updateUserEmailOTP(user.email, otp);
      // await this.notificationService.sendMail({
      //   to: user.email,
      //   subject: 'Change Password OTP',
      //   template: 'forgot-password',
      //   context: {
      //     otp,
      //   },
      // });

      // if (user.phone) {
      //   const message = `Dear ${user.firstName || user.company_name},\n\nYour OTP for password change is: ${otp}\n\nPlease use this code within the next 8 minutes to update your password.\n\nIf you did not request this, please contact our support team immediately.\n\nThank you,\nethusiast`;

      //   this.notificationService
      //     .sendSMSMessage(message, user.phone)
      //     .then((res) => this.logger.log(res))
      //     .catch((error) => this.logger.error(error.stack));
      //   await this.updateUserOTP(user.email, otp);
      // }
      await this.sendOtpToEmailAndPhone(user.email);

      return true;
    } catch (err) {
      this.logger.error(err.stack);
    }
    return undefined;
  }

  async changePassword(
    ethusiastId: string,
    dto: ChangePasswordDto,
  ): Promise<UserEntity | string | undefined> {
    try {
      const user = await this.userRepository.findOne({ ethusiastId });

      if (!user) {
        return 'User not found';
      }

      const isOtpValid = await this.verifyEmailOtp(user.email, dto.code);

      if (!isOtpValid) {
        return 'OTP is invalid';
      }

      const isOldPasswordValid = await bcrypt.compare(
        dto.oldPassword,
        user.password,
      );

      if (!isOldPasswordValid) {
        return 'Old password is incorrect';
      }

      user.password = await bcrypt.hash(dto.newPassword, 10);
      return await this.userRepository.save(user);
    } catch (err) {
      this.logger.error(err.stack);
    }
    return undefined;
  }

  async refreshTokens(
    ethusiastId: string,
    refreshToken: string,
    deviceId: string,
  ): Promise<{
    user: any;
    token: string;
    refresh_token: string;
  }> {
    try {
      const user = await this.userRepository.findByethusiastId(ethusiastId);

      if (!user || !user.refresh_token)
        throw new ForbiddenException('Access Denied');

      // Check if the deviceId in the token matches the user's deviceId
      if (user.deviceId !== deviceId) {
        throw new UnauthorizedException('Invalid device');
      }

      const rtMatches = await argon2.verify(user.refresh_token, refreshToken);

      if (!rtMatches) throw new ForbiddenException('Access Denied');

      const tokens = await this.getJwtTokens(user);
      await this.updateRtHash(user, tokens.refresh_token);

      return tokens;
    } catch (error) {
      if (error instanceof ForbiddenException || UnauthorizedException) {
        throw error;
      } else {
        this.logger.error(error.stack);
      }

      return undefined;
    }
  }

  async logout(ethusiastId: string): Promise<boolean> {
    try {
      const user = await this.userRepository.findByethusiastId(ethusiastId);
      if (user) {
        user.refresh_token = null;
        await this.userRepository.save(user);
      }

      return true;
    } catch (error) {
      this.logger.error(error.stack);
    }
  }

  async deleteAccount(ethusiastId: string): Promise<boolean> {
    try {
      const user = await this.userRepository.findByethusiastId(ethusiastId);
      if (user) {
        await this.userRepository.hardDelete(user.id);
      }

      return true;
    } catch (error) {
      this.logger.error(error.stack);
    }
  }

  async searchUsers(query: string): Promise<UserEntity[]> {
    try {
      const searchQuery = `%${query.toLowerCase()}%`;

      return await this.userRepository
        .query('user')
        .where('LOWER(user.firstName) LIKE :query', {
          query: `%${searchQuery}%`,
        })
        .orWhere('LOWER(user.lastName) LIKE :query', {
          query: `%${searchQuery}%`,
        })
        .orWhere('LOWER(user.company_name) LIKE :query', {
          query: `%${searchQuery}%`,
        })
        .orWhere('LOWER(user.email) LIKE :query', { query: `%${searchQuery}%` })
        .orWhere('LOWER(user.slug) LIKE :query', { query: `%${searchQuery}%` })
        .orWhere('LOWER(user.phone) LIKE :query', { query: `%${searchQuery}%` })
        .orWhere('LOWER(user.ethusiastId) LIKE :query', {
          query: `%${searchQuery}%`,
        })
        .orWhere('LOWER(user.userType) LIKE :query', {
          query: `%${searchQuery}%`,
        })
        .getMany();
    } catch (error) {
      this.logger.error(error.stack);
    }
  }

  async getJwtTokens(user: any): Promise<{
    user: Partial<UserEntity>;
    token: string;
    refresh_token: string;
  }> {
    try {
      const payload = {
        sub: user?.id || '',
        email: user.email,
        phone: user.phone,
        id: user.id,
        slug: user.slug,
        firstName: user?.firstName,
        middleName: user?.middleName,
        lastName: user?.lastName,
        homeAddress: user?.homeAddress || '',
        companyName: user?.company_name,
        ethusiastId: user.ethusiastId,
        country: user.country || '',
        userType: user.userType?.name || '',
        shortId: user?.shortId || '',
        deviceId: user.deviceId,
        apps: user.apps,
      };

      const [at, rt] = await Promise.all([
        this.jwtService.signAsync(payload, {
          secret: this.JWT_SECRET,
          expiresIn: '1h',
          issuer: process.env.JWT_ISSUER || "https://sso-service.com",
          audience: process.env.JWT_ISSUER || "https://sso-service.com",
        }),
        this.jwtService.signAsync(payload, {
          secret: this.JWT_REFRESH_SECRET,
          expiresIn: '7d',
          issuer: process.env.JWT_ISSUER || "https://sso-service.com",
          audience: process.env.JWT_ISSUER || "https://sso-service.com",
        }),
      ]);


      return {
        user: payload,
        token: at,
        refresh_token: rt,
      };
    } catch (error) {
      this.logger.error(error.stack);
    }
  }

  async updateUserDeviceId(
    user: UserEntity,
    newDeviceId: string,
  ): Promise<UserEntity> {
    try {
      user.deviceId = newDeviceId;
      return await this.userRepository.save(user);
    } catch (error) {
      this.logger.error(error.stack);
    }
  }

  async updateRtHash(user: UserEntity, refreshToken: string): Promise<void> {
    try {
      const hash = await argon2.hash(refreshToken);
      user.refresh_token = hash;

      await this.userRepository.save(user);
    } catch (err) {
      this.logger.error(err.stack);
    }
  }

}
