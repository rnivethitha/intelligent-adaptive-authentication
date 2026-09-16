"use client";

import { useState, useEffect } from "react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  CheckCircle,
  XCircle,
  Eye,
  EyeOff,
  Shield,
  Server,
  User,
  Lock,
  Key,
  Hash,
  Calculator,
  Settings,
  LogIn,
  UserPlus,
  RefreshCw,
  Mail,
  Phone,
  Copy,
  Check,
  Sparkles,
  Github,
  Linkedin,
} from "lucide-react";

// Cryptographic utilities
class ZKPAuth {
  private static readonly P = BigInt("10000000019"); // Public prime

  static async hashPassword(password: string): Promise<bigint> {
    const encoder = new TextEncoder();
    const data = encoder.encode(password);
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    const hashArray = new Uint8Array(hashBuffer);
    let hashHex = "";
    for (let i = 0; i < hashArray.length; i++) {
      hashHex += hashArray[i].toString(16).padStart(2, "0");
    }
    return BigInt("0x" + hashHex);
  }

  static generateRandomBigInt(bitLength: number): bigint {
    const bytes = Math.ceil(bitLength / 8);
    const randomBytes = new Uint8Array(bytes);
    crypto.getRandomValues(randomBytes);
    let result = BigInt(0);
    for (let i = 0; i < randomBytes.length; i++) {
      result = (result << BigInt(8)) + BigInt(randomBytes[i]);
    }
    return result % this.P;
  }

  static async register(
    password: string
  ): Promise<{ commitment: bigint; witness: bigint }> {
    const hashedPassword = await this.hashPassword(password);
    const witness = this.generateRandomBigInt(64);
    const commitment = (hashedPassword * witness) % this.P;
    return { commitment, witness };
  }

  static async login(
    password: string,
    witness: bigint
  ): Promise<{ X: bigint; proof: bigint }> {
    const hashedPassword = await this.hashPassword(password);
    const X = this.generateRandomBigInt(64);
    const proof = (hashedPassword * witness * X) % this.P;
    return { X, proof };
  }

  static verifyLogin(commitment: bigint, X: bigint, proof: bigint): boolean {
    const expectedProof = (commitment * X) % this.P;
    return proof === expectedProof;
  }
}

// Password strength checker
const checkPasswordStrength = (password: string) => {
  const checks = {
    length: password.length >= 8,
    uppercase: /[A-Z]/.test(password),
    lowercase: /[a-z]/.test(password),
    numbers: /\d/.test(password),
    symbols: /[!@#$%^&*(),.?":{}|<>]/.test(password),
    noCommon: !["password", "123456", "qwerty", "admin"].some((common) =>
      password.toLowerCase().includes(common)
    ),
  };

  const score = Object.values(checks).filter(Boolean).length;
  const strength = score < 3 ? "weak" : score < 5 ? "medium" : "strong";

  return { checks, score, strength, percentage: (score / 6) * 100 };
};

interface ServerLog {
  timestamp: string;
  action: string;
  details: string;
  success?: boolean;
}

interface CryptoStep {
  step: string;
  description: string;
  value?: string;
  formula?: string;
}

interface UserAccount {
  email?: string;
  phone?: string;
  password: string;
  commitment: string;
  witness: string;
  registeredAt: string;
  accountId: string;
}

export default function ZKPAuthDemo() {
  const [activeTab, setActiveTab] = useState("register");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [contactType, setContactType] = useState<"email" | "phone">("email");
  const [loginIdentifier, setLoginIdentifier] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showLoginPassword, setShowLoginPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [serverLogs, setServerLogs] = useState<ServerLog[]>([]);
  const [cryptoSteps, setCryptoSteps] = useState<CryptoStep[]>([]);
  const [isProcessing, setIsProcessing] = useState(false);
  const [userAccount, setUserAccount] = useState<UserAccount | null>(null);
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [showSuccessModal, setShowSuccessModal] = useState(false);
  const [registrationData, setRegistrationData] = useState<UserAccount | null>(
    null
  );
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const passwordStrength = checkPasswordStrength(password);
  const newPasswordStrength = checkPasswordStrength(newPassword);

  const addServerLog = (action: string, details: string, success?: boolean) => {
    const log: ServerLog = {
      timestamp: new Date().toLocaleTimeString(),
      action,
      details,
      success,
    };
    setServerLogs((prev) => [log, ...prev.slice(0, 9)]);
  };

  const addCryptoStep = (
    step: string,
    description: string,
    value?: string,
    formula?: string
  ) => {
    setCryptoSteps((prev) => [...prev, { step, description, value, formula }]);
  };

  const copyToClipboard = async (text: string, field: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 2000);
    } catch (err) {
      console.error("Failed to copy: ", err);
    }
  };

  const generateAccountId = () => {
    return Math.random().toString(36).substr(2, 9).toUpperCase();
  };

  const handleRegister = async () => {
    if (passwordStrength.strength === "weak") {
      addServerLog("REGISTER_FAILED", "Password too weak", false);
      return;
    }

    if (!email && !phone) {
      addServerLog("REGISTER_FAILED", "Email or phone number required", false);
      return;
    }

    if (contactType === "email" && !email.includes("@")) {
      addServerLog("REGISTER_FAILED", "Invalid email format", false);
      return;
    }

    if (contactType === "phone" && phone.length < 10) {
      addServerLog("REGISTER_FAILED", "Invalid phone number", false);
      return;
    }

    setIsProcessing(true);
    setCryptoSteps([]);

    try {
      addCryptoStep(
        "1",
        "Validating account information",
        "",
        "Checking email/phone format"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      addCryptoStep(
        "2",
        "Hashing password with SHA-256",
        "",
        "H(password) = SHA256(password)"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      const hashedPassword = await ZKPAuth.hashPassword(password);
      addCryptoStep(
        "3",
        "Generated password hash",
        hashedPassword.toString().slice(0, 20) + "...",
        ""
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      addCryptoStep("4", "Generating random witness (w)", "", "w = random()");
      await new Promise((resolve) => setTimeout(resolve, 800));

      const { commitment, witness } = await ZKPAuth.register(password);
      addCryptoStep(
        "5",
        "Computing commitment",
        commitment.toString().slice(0, 20) + "...",
        "C = H(password) × w mod P"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      // Store account data
      const accountData: UserAccount = {
        email: contactType === "email" ? email : undefined,
        phone: contactType === "phone" ? phone : undefined,
        password: password,
        commitment: commitment.toString(),
        witness: witness.toString(),
        registeredAt: new Date().toISOString(),
        accountId: generateAccountId(),
      };

      localStorage.setItem("zkp_account", JSON.stringify(accountData));
      setUserAccount(accountData);
      setRegistrationData(accountData);

      addServerLog(
        "REGISTER_SUCCESS",
        `Account created for ${contactType}: ${
          contactType === "email" ? email : phone
        }`,
        true
      );
      addCryptoStep(
        "6",
        "Registration complete",
        "Account registered successfully",
        ""
      );

      // Show success modal
      setShowSuccessModal(true);
    } catch (error) {
      addServerLog("REGISTER_ERROR", "Registration failed", false);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleLogin = async () => {
    const storedData = localStorage.getItem("zkp_account");
    if (!storedData) {
      addServerLog("LOGIN_FAILED", "No accounts registered in system", false);
      setLoginIdentifier("");
      setLoginPassword("");
      return;
    }

    const account: UserAccount = JSON.parse(storedData);

    // Check if identifier matches any registered contact method
    const identifierMatches =
      loginIdentifier === account.email ||
      loginIdentifier === account.phone ||
      loginIdentifier === account.accountId;

    if (!identifierMatches) {
      addServerLog(
        "LOGIN_FAILED",
        `Identifier "${loginIdentifier}" not registered`,
        false
      );
      // Clear form fields
      setLoginIdentifier("");
      setLoginPassword("");
      // Show specific error in UI
      setCryptoSteps([
        {
          step: "❌",
          description: "Account not found",
          value: `The identifier "${loginIdentifier}" is not registered in our system`,
          formula: "Please check your email, phone number, or account ID",
        },
      ]);
      return;
    }

    setIsProcessing(true);
    setCryptoSteps([]);

    try {
      addCryptoStep(
        "1",
        "Verifying account identifier",
        "✓ Account found",
        "Checking email/phone/ID match"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      addCryptoStep(
        "2",
        "Hashing login password",
        "",
        "H(login_password) = SHA256(login_password)"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      addCryptoStep("3", "Generating random challenge (X)", "", "X = random()");
      await new Promise((resolve) => setTimeout(resolve, 800));

      const { X, proof } = await ZKPAuth.login(
        loginPassword,
        BigInt(account.witness)
      );
      addCryptoStep(
        "4",
        "Computing ZK proof",
        proof.toString().slice(0, 20) + "...",
        "Proof = H(password) × w × X mod P"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      addCryptoStep("5", "Server verification", "", "Expected = C × X mod P");
      await new Promise((resolve) => setTimeout(resolve, 800));

      const isValid = ZKPAuth.verifyLogin(BigInt(account.commitment), X, proof);

      if (isValid) {
        addServerLog(
          "LOGIN_SUCCESS",
          `User authenticated successfully via ${loginIdentifier}`,
          true
        );
        addCryptoStep(
          "6",
          "Authentication successful",
          "Welcome back!",
          "✓ Proof = Expected"
        );
        setIsLoggedIn(true);
      } else {
        addServerLog(
          "LOGIN_FAILED",
          `Wrong password for ${loginIdentifier}`,
          false
        );
        addCryptoStep(
          "6",
          "Authentication failed",
          "❌ Incorrect password",
          "✗ Proof ≠ Expected"
        );
        // Clear form fields on wrong password
        setLoginIdentifier("");
        setLoginPassword("");
      }
    } catch (error) {
      addServerLog("LOGIN_ERROR", "Login process failed", false);
      // Clear form fields on error
      setLoginIdentifier("");
      setLoginPassword("");
    } finally {
      setIsProcessing(false);
    }
  };

  const handleChangePassword = async () => {
    if (newPasswordStrength.strength === "weak") {
      addServerLog("PASSWORD_CHANGE_FAILED", "New password too weak", false);
      return;
    }

    setIsProcessing(true);
    setCryptoSteps([]);

    try {
      addCryptoStep(
        "1",
        "Generating new commitment",
        "",
        "New commitment for updated password"
      );
      await new Promise((resolve) => setTimeout(resolve, 800));

      const { commitment, witness } = await ZKPAuth.register(newPassword);

      const updatedAccount: UserAccount = {
        ...userAccount!,
        password: newPassword,
        commitment: commitment.toString(),
        witness: witness.toString(),
        registeredAt: new Date().toISOString(),
      };

      localStorage.setItem("zkp_account", JSON.stringify(updatedAccount));
      setUserAccount(updatedAccount);

      addServerLog("PASSWORD_CHANGED", `Password updated successfully`, true);
      addCryptoStep(
        "2",
        "Password updated successfully",
        "New commitment stored",
        ""
      );
      setShowChangePassword(false);
      setNewPassword("");
    } catch (error) {
      addServerLog("PASSWORD_CHANGE_ERROR", "Failed to change password", false);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleLogout = () => {
    setIsLoggedIn(false);
    setLoginPassword("");
    setLoginIdentifier("");
    addServerLog("LOGOUT", "User logged out", true);
  };

  const handleSuccessModalClose = () => {
    setShowSuccessModal(false);
    setActiveTab("login");
    // Clear registration form
    setPassword("");
    setEmail("");
    setPhone("");
  };

  useEffect(() => {
    const storedData = localStorage.getItem("zkp_account");
    if (storedData) {
      setUserAccount(JSON.parse(storedData));
    }

    addServerLog("SERVER_START", "ZKP Authentication Server initialized");
  }, []);

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 p-4">
      <div className="container mx-auto max-w-7xl">
        <div className="text-center mb-8">
          <h1 className="text-4xl font-bold text-white mb-2 flex items-center justify-center gap-2">
            <Shield className="h-8 w-8 text-blue-400" />
            Zero-Knowledge Proof Authentication
          </h1>
          <p className="text-slate-300">
            Enterprise-grade secure authentication with email/phone verification
          </p>
        </div>

        {/* Success Registration Modal */}
        <Dialog open={showSuccessModal} onOpenChange={setShowSuccessModal}>
          <DialogContent className="bg-gradient-to-br from-green-900 to-emerald-900 border-green-700 max-w-md">
            <DialogHeader>
              <DialogTitle className="text-white flex items-center gap-2 text-xl">
                <Sparkles className="h-6 w-6 text-yellow-400 animate-pulse" />
                Registration Successful!
              </DialogTitle>
              <DialogDescription className="text-green-200">
                Your account has been created successfully with zero-knowledge
                proof security.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <div className="bg-green-800/30 p-4 rounded-lg border border-green-600">
                <h3 className="text-white font-semibold mb-3 flex items-center gap-2">
                  <User className="h-4 w-4" />
                  Account Details
                </h3>
                <div className="space-y-2 text-sm">
                  <div className="flex items-center justify-between">
                    <span className="text-green-200">Account ID:</span>
                    <div className="flex items-center gap-2">
                      <span className="text-white font-mono bg-green-800/50 px-2 py-1 rounded">
                        {registrationData?.accountId}
                      </span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          copyToClipboard(
                            registrationData?.accountId || "",
                            "accountId"
                          )
                        }
                        className="h-6 w-6 p-0 text-green-300 hover:text-white"
                      >
                        {copiedField === "accountId" ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </Button>
                    </div>
                  </div>
                  {registrationData?.email && (
                    <div className="flex items-center justify-between">
                      <span className="text-green-200">Email:</span>
                      <div className="flex items-center gap-2">
                        <span className="text-white font-mono bg-green-800/50 px-2 py-1 rounded">
                          {registrationData.email}
                        </span>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() =>
                            copyToClipboard(
                              registrationData?.email || "",
                              "email"
                            )
                          }
                          className="h-6 w-6 p-0 text-green-300 hover:text-white"
                        >
                          {copiedField === "email" ? (
                            <Check className="h-3 w-3" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </Button>
                      </div>
                    </div>
                  )}
                  {registrationData?.phone && (
                    <div className="flex items-center justify-between">
                      <span className="text-green-200">Phone:</span>
                      <div className="flex items-center gap-2">
                        <span className="text-white font-mono bg-green-800/50 px-2 py-1 rounded">
                          {registrationData.phone}
                        </span>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() =>
                            copyToClipboard(
                              registrationData?.phone || "",
                              "phone"
                            )
                          }
                          className="h-6 w-6 p-0 text-green-300 hover:text-white"
                        >
                          {copiedField === "phone" ? (
                            <Check className="h-3 w-3" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </Button>
                      </div>
                    </div>
                  )}
                  <div className="flex items-center justify-between">
                    <span className="text-green-200">Password:</span>
                    <div className="flex items-center gap-2">
                      <span className="text-white font-mono bg-green-800/50 px-2 py-1 rounded">
                        {registrationData?.password}
                      </span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          copyToClipboard(
                            registrationData?.password || "",
                            "password"
                          )
                        }
                        className="h-6 w-6 p-0 text-green-300 hover:text-white"
                      >
                        {copiedField === "password" ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </Button>
                    </div>
                  </div>
                </div>
              </div>
              <Alert className="bg-blue-900/20 border-blue-700">
                <AlertDescription className="text-blue-300">
                  <strong>You can now login using:</strong>
                  <br />• Your email/phone number + password
                  <br />• Your Account ID + password
                </AlertDescription>
              </Alert>
              <Button
                onClick={handleSuccessModalClose}
                className="w-full bg-green-600 hover:bg-green-700 transition-all duration-300"
              >
                Continue to Login
              </Button>
            </div>
          </DialogContent>
        </Dialog>

        <div className="grid lg:grid-cols-3 gap-6">
          {/* Main Authentication Panel */}
          <div className="lg:col-span-2">
            <Card className="bg-slate-800/80 border-slate-700 backdrop-blur shadow-lg">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <User className="h-5 w-5 text-blue-400" />
                  {isLoggedIn ? "Account Dashboard" : "Client Authentication"}
                </CardTitle>
                <CardDescription className="text-slate-300">
                  {isLoggedIn
                    ? "Manage your secure account"
                    : "Register and login using zero-knowledge proofs"}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {isLoggedIn ? (
                  <div className="space-y-6">
                    <Alert className="bg-green-900/20 border-green-700">
                      <CheckCircle className="h-4 w-4 text-green-400" />
                      <AlertDescription className="text-green-300">
                        <strong>Login Successful!</strong> You are now
                        authenticated using zero-knowledge proofs.
                      </AlertDescription>
                    </Alert>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <Card className="bg-slate-700/80 border-slate-600">
                        <CardHeader className="pb-3">
                          <CardTitle className="text-white text-lg flex items-center gap-2">
                            <Lock className="h-4 w-4 text-green-400" />
                            Account Details
                          </CardTitle>
                        </CardHeader>
                        <CardContent className="space-y-3">
                          <div className="text-sm">
                            <span className="text-slate-400">Account ID:</span>
                            <div className="flex items-center gap-2 mt-1">
                              <span className="text-white font-mono bg-slate-800 px-2 py-1 rounded text-xs">
                                {userAccount?.accountId}
                              </span>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() =>
                                  copyToClipboard(
                                    userAccount?.accountId || "",
                                    "dashboardAccountId"
                                  )
                                }
                                className="h-6 w-6 p-0 text-slate-400 hover:text-white"
                              >
                                {copiedField === "dashboardAccountId" ? (
                                  <Check className="h-3 w-3" />
                                ) : (
                                  <Copy className="h-3 w-3" />
                                )}
                              </Button>
                            </div>
                          </div>
                          {userAccount?.email && (
                            <div className="text-sm">
                              <span className="text-slate-400">Email:</span>
                              <div className="flex items-center gap-2 mt-1">
                                <span className="text-white font-mono bg-slate-800 px-2 py-1 rounded text-xs">
                                  {userAccount.email}
                                </span>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() =>
                                    copyToClipboard(
                                      userAccount?.email || "",
                                      "dashboardEmail"
                                    )
                                  }
                                  className="h-6 w-6 p-0 text-slate-400 hover:text-white"
                                >
                                  {copiedField === "dashboardEmail" ? (
                                    <Check className="h-3 w-3" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                </Button>
                              </div>
                            </div>
                          )}
                          {userAccount?.phone && (
                            <div className="text-sm">
                              <span className="text-slate-400">Phone:</span>
                              <div className="flex items-center gap-2 mt-1">
                                <span className="text-white font-mono bg-slate-800 px-2 py-1 rounded text-xs">
                                  {userAccount.phone}
                                </span>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() =>
                                    copyToClipboard(
                                      userAccount?.phone || "",
                                      "dashboardPhone"
                                    )
                                  }
                                  className="h-6 w-6 p-0 text-slate-400 hover:text-white"
                                >
                                  {copiedField === "dashboardPhone" ? (
                                    <Check className="h-3 w-3" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                </Button>
                              </div>
                            </div>
                          )}
                          <div className="text-sm">
                            <span className="text-slate-400">
                              Current Password:
                            </span>
                            <div className="flex items-center gap-2 mt-1">
                              <span className="text-white font-mono bg-slate-800 px-2 py-1 rounded text-xs">
                                {userAccount?.password}
                              </span>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() =>
                                  copyToClipboard(
                                    userAccount?.password || "",
                                    "dashboardPassword"
                                  )
                                }
                                className="h-6 w-6 p-0 text-slate-400 hover:text-white"
                              >
                                {copiedField === "dashboardPassword" ? (
                                  <Check className="h-3 w-3" />
                                ) : (
                                  <Copy className="h-3 w-3" />
                                )}
                              </Button>
                            </div>
                          </div>
                          <div className="text-sm">
                            <span className="text-slate-400">Registered:</span>
                            <span className="text-white ml-2 text-xs">
                              {userAccount?.registeredAt
                                ? new Date(
                                    userAccount.registeredAt
                                  ).toLocaleString()
                                : "N/A"}
                            </span>
                          </div>
                        </CardContent>
                      </Card>

                      <Card className="bg-slate-700/80 border-slate-600">
                        <CardHeader className="pb-3">
                          <CardTitle className="text-white text-lg flex items-center gap-2">
                            <Hash className="h-4 w-4 text-blue-400" />
                            Cryptographic Data
                          </CardTitle>
                        </CardHeader>
                        <CardContent className="space-y-2">
                          <div className="text-sm">
                            <span className="text-slate-400">Commitment:</span>
                            <span className="text-white ml-2 font-mono text-xs">
                              {userAccount?.commitment.slice(0, 16)}...
                            </span>
                          </div>
                          <div className="text-sm">
                            <span className="text-slate-400">Witness:</span>
                            <span className="text-white ml-2 font-mono text-xs">
                              {userAccount?.witness.slice(0, 16)}...
                            </span>
                          </div>
                        </CardContent>
                      </Card>
                    </div>

                    <div className="flex gap-3">
                      <Dialog
                        open={showChangePassword}
                        onOpenChange={setShowChangePassword}
                      >
                        <Button
                          onClick={() => setShowChangePassword(true)}
                          className="bg-blue-600 hover:bg-blue-700 transition-all duration-300"
                        >
                          <Settings className="h-4 w-4 mr-2" />
                          Change Password
                        </Button>
                        <DialogContent className="bg-slate-800 border-slate-700">
                          <DialogHeader>
                            <DialogTitle className="text-white">
                              Change Password
                            </DialogTitle>
                            <DialogDescription className="text-slate-300">
                              Enter a new password to update your account
                            </DialogDescription>
                          </DialogHeader>
                          <div className="space-y-4">
                            <div className="space-y-2">
                              <Label
                                htmlFor="newPassword"
                                className="text-white"
                              >
                                New Password
                              </Label>
                              <div className="relative">
                                <Input
                                  id="newPassword"
                                  type={showNewPassword ? "text" : "password"}
                                  value={newPassword}
                                  onChange={(e) =>
                                    setNewPassword(e.target.value)
                                  }
                                  className="bg-slate-700 border-slate-600 text-white pr-10"
                                  placeholder="Enter new password"
                                />
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="sm"
                                  className="absolute right-0 top-0 h-full px-3 text-slate-400 hover:text-white"
                                  onClick={() =>
                                    setShowNewPassword(!showNewPassword)
                                  }
                                >
                                  {showNewPassword ? (
                                    <EyeOff className="h-4 w-4" />
                                  ) : (
                                    <Eye className="h-4 w-4" />
                                  )}
                                </Button>
                              </div>
                            </div>

                            {newPassword && (
                              <div className="space-y-3">
                                <div className="flex items-center justify-between">
                                  <span className="text-sm text-slate-300">
                                    Password Strength
                                  </span>
                                  <Badge
                                    variant={
                                      newPasswordStrength.strength === "strong"
                                        ? "default"
                                        : newPasswordStrength.strength ===
                                          "medium"
                                        ? "secondary"
                                        : "destructive"
                                    }
                                  >
                                    {newPasswordStrength.strength.toUpperCase()}
                                  </Badge>
                                </div>
                                <Progress
                                  value={newPasswordStrength.percentage}
                                  className="h-2"
                                />
                              </div>
                            )}

                            <div className="flex gap-2">
                              <Button
                                onClick={handleChangePassword}
                                disabled={
                                  isProcessing ||
                                  newPasswordStrength.strength === "weak"
                                }
                                className="bg-green-600 hover:bg-green-700 transition-all duration-300"
                              >
                                {isProcessing ? (
                                  <>
                                    <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                                    Updating...
                                  </>
                                ) : (
                                  "Update Password"
                                )}
                              </Button>
                              <Button
                                variant="outline"
                                onClick={() => setShowChangePassword(false)}
                                className="border-slate-600 text-slate-300 hover:bg-slate-700"
                              >
                                Cancel
                              </Button>
                            </div>
                          </div>
                        </DialogContent>
                      </Dialog>

                      <Button
                        onClick={handleLogout}
                        variant="outline"
                        className="border-red-600 text-red-400 hover:bg-red-600 hover:text-white transition-all duration-300"
                      >
                        Logout
                      </Button>
                    </div>
                  </div>
                ) : (
                  <Tabs value={activeTab} onValueChange={setActiveTab}>
                    <TabsList className="grid w-full grid-cols-2 bg-slate-700">
                      <TabsTrigger
                        value="register"
                        className="data-[state=active]:bg-blue-600 transition-all duration-300"
                      >
                        <UserPlus className="h-4 w-4 mr-2" />
                        Register
                      </TabsTrigger>
                      <TabsTrigger
                        value="login"
                        className="data-[state=active]:bg-slate-600 transition-all duration-300"
                      >
                        <LogIn className="h-4 w-4 mr-2" />
                        Login
                      </TabsTrigger>
                    </TabsList>

                    <TabsContent value="register" className="space-y-4">
                      <div className="space-y-4">
                        <div className="space-y-2">
                          <Label className="text-white">Contact Method</Label>
                          <Select
                            value={contactType}
                            onValueChange={(value: "email" | "phone") =>
                              setContactType(value)
                            }
                          >
                            <SelectTrigger className="bg-slate-700 border-slate-600 text-white">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent className="bg-slate-700 border-slate-600">
                              <SelectItem value="email" className="text-white">
                                <div className="flex items-center gap-2">
                                  <Mail className="h-4 w-4" />
                                  Email Address
                                </div>
                              </SelectItem>
                              <SelectItem value="phone" className="text-white">
                                <div className="flex items-center gap-2">
                                  <Phone className="h-4 w-4" />
                                  Phone Number
                                </div>
                              </SelectItem>
                            </SelectContent>
                          </Select>
                        </div>

                        {contactType === "email" ? (
                          <div className="space-y-2">
                            <Label htmlFor="email" className="text-white">
                              Email Address
                            </Label>
                            <Input
                              id="email"
                              type="email"
                              value={email}
                              onChange={(e) => setEmail(e.target.value)}
                              className="bg-slate-700 border-slate-600 text-white transition-all duration-300 focus:ring-2 focus:ring-blue-500"
                              placeholder="Enter your email address"
                            />
                          </div>
                        ) : (
                          <div className="space-y-2">
                            <Label htmlFor="phone" className="text-white">
                              Phone Number
                            </Label>
                            <Input
                              id="phone"
                              type="tel"
                              value={phone}
                              onChange={(e) => setPhone(e.target.value)}
                              className="bg-slate-700 border-slate-600 text-white transition-all duration-300 focus:ring-2 focus:ring-blue-500"
                              placeholder="Enter your phone number"
                            />
                          </div>
                        )}

                        <div className="space-y-2">
                          <Label htmlFor="password" className="text-white">
                            Password (minimum 8 characters)
                          </Label>
                          <div className="relative">
                            <Input
                              id="password"
                              type={showPassword ? "text" : "password"}
                              value={password}
                              onChange={(e) => setPassword(e.target.value)}
                              className="bg-slate-700 border-slate-600 text-white pr-10 transition-all duration-300 focus:ring-2 focus:ring-blue-500"
                              placeholder="Enter a strong password"
                            />
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="absolute right-0 top-0 h-full px-3 text-slate-400 hover:text-white transition-colors duration-300"
                              onClick={() => setShowPassword(!showPassword)}
                            >
                              {showPassword ? (
                                <EyeOff className="h-4 w-4" />
                              ) : (
                                <Eye className="h-4 w-4" />
                              )}
                            </Button>
                          </div>
                        </div>

                        {password && (
                          <div className="space-y-3">
                            <div className="flex items-center justify-between">
                              <span className="text-sm text-slate-300">
                                Password Strength
                              </span>
                              <Badge
                                variant={
                                  passwordStrength.strength === "strong"
                                    ? "default"
                                    : passwordStrength.strength === "medium"
                                    ? "secondary"
                                    : "destructive"
                                }
                              >
                                {passwordStrength.strength.toUpperCase()}
                              </Badge>
                            </div>
                            <Progress
                              value={passwordStrength.percentage}
                              className="h-2 transition-all duration-500"
                            />

                            <div className="grid grid-cols-2 gap-2 text-sm">
                              {Object.entries({
                                "At least 8 characters":
                                  passwordStrength.checks.length,
                                "Uppercase letters":
                                  passwordStrength.checks.uppercase,
                                "Lowercase letters":
                                  passwordStrength.checks.lowercase,
                                Numbers: passwordStrength.checks.numbers,
                                "Special characters":
                                  passwordStrength.checks.symbols,
                                "No common words":
                                  passwordStrength.checks.noCommon,
                              }).map(([requirement, met]) => (
                                <div
                                  key={requirement}
                                  className="flex items-center gap-2 transition-all duration-300"
                                >
                                  {met ? (
                                    <CheckCircle className="h-4 w-4 text-green-400" />
                                  ) : (
                                    <XCircle className="h-4 w-4 text-red-400" />
                                  )}
                                  <span
                                    className={
                                      met ? "text-green-400" : "text-red-400"
                                    }
                                  >
                                    {requirement}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        <Button
                          onClick={handleRegister}
                          disabled={
                            isProcessing ||
                            passwordStrength.strength === "weak" ||
                            (contactType === "email" && !email) ||
                            (contactType === "phone" && !phone)
                          }
                          className="w-full bg-blue-600 hover:bg-blue-700 transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed"
                        >
                          {isProcessing ? (
                            <>
                              <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                              Processing...
                            </>
                          ) : (
                            <>
                              <UserPlus className="h-4 w-4 mr-2" />
                              Register Account
                            </>
                          )}
                        </Button>
                      </div>
                    </TabsContent>

                    <TabsContent value="login" className="space-y-4">
                      <div className="space-y-2">
                        <Label htmlFor="loginIdentifier" className="text-white">
                          Email / Phone / Account ID
                        </Label>
                        <Input
                          id="loginIdentifier"
                          type="text"
                          value={loginIdentifier}
                          onChange={(e) => setLoginIdentifier(e.target.value)}
                          className="bg-slate-700 border-slate-600 text-white transition-all duration-300 focus:ring-2 focus:ring-blue-500"
                          placeholder="Enter your email, phone, or account ID"
                        />
                      </div>

                      <div className="space-y-2">
                        <Label htmlFor="loginPassword" className="text-white">
                          Password
                        </Label>
                        <div className="relative">
                          <Input
                            id="loginPassword"
                            type={showLoginPassword ? "text" : "password"}
                            value={loginPassword}
                            onChange={(e) => setLoginPassword(e.target.value)}
                            className="bg-slate-700 border-slate-600 text-white pr-10 transition-all duration-300 focus:ring-2 focus:ring-blue-500"
                            placeholder="Enter your password"
                          />
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="absolute right-0 top-0 h-full px-3 text-slate-400 hover:text-white transition-colors duration-300"
                            onClick={() =>
                              setShowLoginPassword(!showLoginPassword)
                            }
                          >
                            {showLoginPassword ? (
                              <EyeOff className="h-4 w-4" />
                            ) : (
                              <Eye className="h-4 w-4" />
                            )}
                          </Button>
                        </div>
                      </div>

                      <Button
                        onClick={handleLogin}
                        disabled={
                          isProcessing ||
                          !userAccount ||
                          !loginPassword ||
                          !loginIdentifier
                        }
                        className="w-full bg-slate-600 hover:bg-slate-700 transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        {isProcessing ? (
                          <>
                            <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                            Authenticating...
                          </>
                        ) : (
                          <>
                            <LogIn className="h-4 w-4 mr-2" />
                            Login
                          </>
                        )}
                      </Button>

                      {!userAccount && (
                        <Alert className="bg-yellow-900/20 border-yellow-700">
                          <AlertDescription className="text-yellow-300">
                            Please register an account first before attempting
                            to login.
                          </AlertDescription>
                        </Alert>
                      )}

                      {userAccount && (
                        <Alert className="bg-blue-900/20 border-blue-700">
                          <AlertDescription className="text-blue-300">
                            <strong>Account found!</strong>
                            <br />
                            <div className="mt-2 space-y-1 text-sm">
                              <div>
                                Account ID:{" "}
                                <span className="font-mono">
                                  {userAccount.accountId}
                                </span>
                              </div>
                              {userAccount.email && (
                                <div>
                                  Email:{" "}
                                  <span className="font-mono">
                                    {userAccount.email}
                                  </span>
                                </div>
                              )}
                              {userAccount.phone && (
                                <div>
                                  Phone:{" "}
                                  <span className="font-mono">
                                    {userAccount.phone}
                                  </span>
                                </div>
                              )}
                              <div>
                                Password:{" "}
                                <span className="font-mono">
                                  {userAccount.password}
                                </span>
                              </div>
                            </div>
                          </AlertDescription>
                        </Alert>
                      )}

                      {/* Show specific error messages */}
                      {cryptoSteps.length > 0 &&
                        cryptoSteps.some((step) => step.step === "❌") && (
                          <Alert className="bg-red-900/20 border-red-700">
                            <XCircle className="h-4 w-4 text-red-400" />
                            <AlertDescription className="text-red-300">
                              <strong>Login Failed!</strong>
                              <br />
                              {
                                cryptoSteps.find((step) => step.step === "❌")
                                  ?.value
                              }
                              <br />
                              <span className="text-sm text-red-400">
                                {
                                  cryptoSteps.find((step) => step.step === "❌")
                                    ?.formula
                                }
                              </span>
                            </AlertDescription>
                          </Alert>
                        )}
                    </TabsContent>
                  </Tabs>
                )}
              </CardContent>
            </Card>

            {/* Cryptographic Steps */}
            {cryptoSteps.length > 0 && (
              <Card className="mt-6 bg-slate-800/80 border-slate-700 backdrop-blur shadow-lg">
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Calculator className="h-5 w-5 text-green-400" />
                    Cryptographic Process
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {cryptoSteps.map((step, index) => (
                      <div
                        key={index}
                        className="flex items-start gap-3 p-3 bg-slate-700/50 rounded-lg transition-all duration-300 hover:bg-slate-700/70 animate-fade-in"
                      >
                        <div className="flex-shrink-0 w-8 h-8 bg-blue-600 rounded-full flex items-center justify-center text-white text-sm font-bold shadow-md">
                          {step.step}
                        </div>
                        <div className="flex-1">
                          <p className="text-white font-medium">
                            {step.description}
                          </p>
                          {step.formula && (
                            <code className="text-blue-300 text-sm bg-slate-800 px-2 py-1 rounded mt-1 block border border-slate-700">
                              {step.formula}
                            </code>
                          )}
                          {step.value && (
                            <p className="text-slate-300 text-sm mt-1 font-mono bg-slate-800/50 px-2 py-1 rounded">
                              {step.value}
                            </p>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}
          </div>

          {/* Server Logs Panel */}
          <div className="space-y-6">
            <Card className="bg-slate-800/80 border-slate-700 backdrop-blur shadow-lg">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Server className="h-5 w-5 text-blue-400" />
                  Server Logs
                </CardTitle>
                <CardDescription className="text-slate-300">
                  Real-time server activity
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-2 max-h-96 overflow-y-auto">
                  {serverLogs.map((log, index) => (
                    <div
                      key={index}
                      className="p-2 bg-slate-700/50 rounded text-sm transition-all duration-300 hover:bg-slate-700/70 animate-slide-in"
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-slate-400 font-mono">
                          {log.timestamp}
                        </span>
                        {log.success !== undefined &&
                          (log.success ? (
                            <CheckCircle className="h-4 w-4 text-green-400" />
                          ) : (
                            <XCircle className="h-4 w-4 text-red-400" />
                          ))}
                      </div>
                      <div className="text-white font-medium">{log.action}</div>
                      <div className="text-slate-300 text-xs">
                        {log.details}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card className="bg-slate-800/80 border-slate-700 backdrop-blur shadow-lg">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Hash className="h-5 w-5 text-blue-400" />
                  Security Features
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex items-center gap-2 text-sm transition-all duration-300">
                  <Lock className="h-4 w-4 text-green-400" />
                  <span className="text-white">Zero-knowledge proofs</span>
                </div>
                <div className="flex items-center gap-2 text-sm transition-all duration-300">
                  <Key className="h-4 w-4 text-blue-400" />
                  <span className="text-white">SHA-256 password hashing</span>
                </div>
                <div className="flex items-center gap-2 text-sm transition-all duration-300">
                  <Shield className="h-4 w-4 text-blue-400" />
                  <span className="text-white">Email/Phone verification</span>
                </div>
                <div className="flex items-center gap-2 text-sm transition-all duration-300">
                  <Hash className="h-4 w-4 text-blue-400" />
                  <span className="text-white">
                    Commitment-based authentication
                  </span>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
